use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::time::timeout;

const STDOUT_LIMIT: usize = 16 * 1024 * 1024;
const STDERR_LIMIT: usize = 64 * 1024;
const PROVIDER_LIMIT: u64 = 256 * 1024 * 1024;
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(120);

// Anchore's Syft configuration reference documents these options. The provider
// runs with normal OS permissions and must only receive operator-trusted inputs.
const SYFT_CONFIG: &str = r#"
check-for-app-update: false
enrich: []
parallelism: 1
compliance:
  missing-version: keep
cpp:
  vcpkg-allow-git-clone: false
golang:
  search-local-mod-cache-licenses: false
  search-local-vendor-licenses: false
  search-remote-licenses: false
  use-packages-lib: false
java:
  use-network: false
  use-maven-local-repository: false
  resolve-transitive-dependencies: false
javascript:
  search-remote-licenses: false
  include-dev-dependencies: true
python:
  search-remote-licenses: false
  guess-unpinned-requirements: false
"#;

pub async fn discover_directory(
    directory: &Path,
    provider: &Path,
    expected_sha256: &str,
) -> Result<Vec<u8>> {
    let directory = directory.to_path_buf();
    let provider = provider.to_path_buf();
    let expected_sha256 = expected_sha256.to_owned();
    let (_temp, working, executable, source) = tokio::task::spawn_blocking(move || {
        let source = directory
            .canonicalize()
            .context("resolving discovery directory")?;
        ensure!(source.is_dir(), "discovery source must be a directory");

        let temp = tempfile::Builder::new()
            .prefix("ase-syft-")
            .tempdir()
            .context("creating Syft working directory")?;
        let working = temp
            .path()
            .canonicalize()
            .context("resolving Syft working directory")?;
        let executable = stage_verified_provider(&provider, &expected_sha256, &working)?;
        fs::write(working.join("syft.yaml"), SYFT_CONFIG).context("writing Syft configuration")?;
        Ok::<_, anyhow::Error>((temp, working, executable, source))
    })
    .await
    .context("preparing Syft discovery")??;
    let mut command = syft_command(&executable, &working, &source);
    run_bounded(&mut command, DISCOVERY_TIMEOUT).await
}

fn stage_verified_provider(provider: &Path, expected_sha256: &str, temp: &Path) -> Result<PathBuf> {
    ensure!(
        provider.is_absolute(),
        "Syft executable path must be absolute"
    );
    ensure!(
        expected_sha256.len() == 64 && expected_sha256.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "Syft SHA-256 must be exactly 64 hexadecimal characters"
    );
    ensure!(
        provider.is_file(),
        "Syft provider path must name a regular file"
    );
    let mut provider = File::open(provider).context("opening operator-supplied Syft executable")?;
    let metadata = provider.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() <= PROVIDER_LIMIT,
        "Syft provider must be a regular file of at most 256 MiB"
    );

    // Execute the private copy so checking and opening an operator path are
    // never performed against two separate versions of the executable.
    let executable = temp.join(format!("syft{}", std::env::consts::EXE_SUFFIX));
    let mut staged = File::create_new(&executable).context("staging Syft executable")?;
    let mut hasher = Sha256::new();
    let mut chunk = [0; 16 * 1024];
    let mut remaining = PROVIDER_LIMIT;
    loop {
        let count = provider
            .read(&mut chunk)
            .context("reading Syft executable")?;
        if count == 0 {
            break;
        }
        remaining = remaining
            .checked_sub(count as u64)
            .context("Syft provider exceeded the 256 MiB size limit")?;
        hasher.update(&chunk[..count]);
        staged
            .write_all(&chunk[..count])
            .context("writing verified copy of Syft")?;
    }
    ensure!(
        format!("{:x}", hasher.finalize()).eq_ignore_ascii_case(expected_sha256),
        "Syft executable SHA-256 did not match its configured digest"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        staged.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    Ok(executable)
}

fn syft_command(executable: &Path, temp: &Path, directory: &Path) -> Command {
    let mut source = OsString::from("dir:");
    source.push(directory);
    let mut command = Command::new(executable);
    command
        .arg("scan")
        .arg(source)
        .arg("--config")
        .arg(temp.join("syft.yaml"))
        .args(["--output", "cyclonedx-json", "--quiet"])
        .current_dir(temp)
        .env_clear()
        .env("HOME", temp)
        .env("USERPROFILE", temp)
        .env("XDG_CONFIG_HOME", temp)
        .env("TMPDIR", temp)
        .env("TEMP", temp)
        .env("TMP", temp)
        .env("PATH", OsStr::new(""))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

async fn run_bounded(command: &mut Command, duration: Duration) -> Result<Vec<u8>> {
    let mut child = command
        .spawn()
        .context("starting verified Syft executable")?;
    let stdout = child.stdout.take().context("opening Syft stdout")?;
    let stderr = child.stderr.take().context("opening Syft stderr")?;
    let collected = timeout(duration, async {
        tokio::try_join!(
            read_bounded(stdout, STDOUT_LIMIT, "stdout"),
            read_bounded(stderr, STDERR_LIMIT, "stderr"),
            async { child.wait().await.context("waiting for Syft") },
        )
    })
    .await
    .map_err(|_| anyhow!("Syft discovery exceeded its wall-time limit"))
    .flatten();
    let (stdout, stderr, status) = match collected {
        Ok(output) => output,
        Err(error) => {
            let _ = child.start_kill();
            let _ = timeout(Duration::from_secs(2), child.wait()).await;
            return Err(error);
        }
    };
    ensure!(
        status.success(),
        "Syft discovery failed with {status} and {} bytes of diagnostics",
        stderr.len()
    );
    ensure!(!stdout.is_empty(), "Syft discovery returned no SBOM");
    Ok(stdout)
}

async fn read_bounded(
    stream: impl AsyncRead + Unpin,
    limit: usize,
    name: &'static str,
) -> Result<Vec<u8>> {
    let mut stream = stream.take((limit + 1) as u64);
    let mut bytes = Vec::new();
    stream
        .read_to_end(&mut bytes)
        .await
        .with_context(|| format!("reading Syft {name}"))?;
    ensure!(bytes.len() <= limit, "Syft exceeded its {name} limit");
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verifies_the_exact_executable_bytes_before_selecting_the_copy() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let provider = temp.path().join("provider");
        let working = tempfile::tempdir()?;
        fs::write(&provider, b"operator-supplied executable bytes")?;
        assert!(stage_verified_provider(&provider, &"0".repeat(64), working.path()).is_err());
        let working = tempfile::tempdir()?;
        let digest = format!("{:x}", Sha256::digest(fs::read(&provider)?));
        let executable = stage_verified_provider(&provider, &digest, working.path())?;
        fs::write(provider, b"changed after verification")?;
        assert_eq!(fs::read(executable)?, b"operator-supplied executable bytes");
        Ok(())
    }

    #[test]
    fn uses_a_local_directory_argument_without_shell_or_inherited_environment() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let target = temp.path().join("my project --config injected");
        let command = syft_command(&temp.path().join("syft"), temp.path(), &target);
        let args: Vec<_> = command.as_std().get_args().collect();
        assert_eq!(args[0], "scan");
        assert_eq!(args[1], format!("dir:{}", target.display()).as_str());
        assert_eq!(args[2], "--config");
        assert_eq!(args[4..], ["--output", "cyclonedx-json", "--quiet"]);
        assert_eq!(command.as_std().get_current_dir(), Some(temp.path()));
        assert!(
            command
                .as_std()
                .get_envs()
                .any(|(key, value)| key == "PATH" && value == Some(OsStr::new("")))
        );
        Ok(())
    }

    #[tokio::test]
    async fn bounds_provider_output() -> Result<()> {
        assert_eq!(read_bounded(&b"1234"[..], 4, "stdout").await?, b"1234");
        assert!(read_bounded(&b"12345"[..], 4, "stderr").await.is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn stops_a_provider_that_exceeds_the_deadline() -> Result<()> {
        let mut command = Command::new("/bin/sleep");
        command
            .arg("5")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let result = run_bounded(&mut command, Duration::from_millis(20)).await;
        assert!(result.is_err_and(|error| error.to_string().contains("wall-time limit")));
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires an operator-verified Syft executable"]
    async fn discovers_a_local_lockfile_with_real_syft() -> Result<()> {
        let provider = std::env::var("ASE_TEST_SYFT_EXE")?;
        let digest = std::env::var("ASE_TEST_SYFT_SHA256")?;
        let fixture = tempfile::tempdir()?;
        fs::write(
            fixture.path().join("package-lock.json"),
            r#"{
                "name":"example","version":"1.0.0","lockfileVersion":3,
                "packages": {
                    "": {"name":"example","version":"1.0.0","dependencies":{"is-number":"7.0.0"}},
                    "node_modules/is-number": {"version":"7.0.0"}
                }
            }"#,
        )?;
        let raw = discover_directory(fixture.path(), Path::new(&provider), &digest).await?;
        let inventory = crate::inventory::parse_cyclonedx(&raw)?;
        assert!(
            inventory
                .components
                .iter()
                .any(|component| component.purl.as_deref() == Some("pkg:npm/is-number@7.0.0"))
        );
        Ok(())
    }
}
