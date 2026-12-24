pub(crate) mod lockfiles;

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;
use tokio::time::timeout;

const STDOUT_LIMIT: usize = 16 * 1024 * 1024;
const STDERR_LIMIT: usize = 64 * 1024;
const PROVIDER_LIMIT: usize = 256 * 1024 * 1024;
const LOCAL_FILE_LIMIT: u64 = 512 * 1024 * 1024;
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(120);
pub(crate) const NPM_SHRINKWRAP: &str = "npm-shrinkwrap.json";

pub(crate) fn syft_manifest_alias(name: &OsStr) -> Option<&'static str> {
    (name == NPM_SHRINKWRAP).then_some("package-lock.json")
}

pub(crate) fn validate_json_lock(reader: impl Read, name: &str) -> Result<()> {
    serde_json::from_reader::<_, std::collections::BTreeMap<String, serde::de::IgnoredAny>>(reader)
        .with_context(|| format!("invalid JSON in lockfile {name}"))?;
    Ok(())
}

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

pub(crate) async fn discover_git_manifests(
    directory: &Path,
    provider: &Path,
    expected_sha256: &str,
    repository: &str,
    commit: &str,
) -> Result<Vec<u8>> {
    discover_local(
        SourceKind::Directory,
        directory,
        provider,
        expected_sha256,
        Some((repository, commit)),
    )
    .await
}

#[derive(Clone, Copy, Default, clap::ValueEnum)]
pub enum SourceKind {
    #[default]
    Directory,
    OciArchive,
    File,
}

impl SourceKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Directory => "directory",
            Self::OciArchive => "oci-archive",
            Self::File => "file",
        }
    }
}

const REGISTERED_DIRECTORY: &str = "ase-directory:";
const REGISTERED_OCI_ARCHIVE: &str = "ase-oci-archive:";
const REGISTERED_FILE: &str = "ase-file:";

pub fn registration_source(source: &str, kind: Option<SourceKind>) -> Result<String> {
    let path = Path::new(source);
    let kind = kind.or_else(|| {
        ((path.is_absolute() || !source.contains(':')) && path.is_dir())
            .then_some(SourceKind::Directory)
    });
    let Some(kind) = kind else {
        return Ok(source.to_owned());
    };
    let path = path
        .canonicalize()
        .context("resolving local registration path")?;
    let prefix = match kind {
        SourceKind::Directory => {
            ensure!(path.is_dir(), "registered source must be a directory");
            REGISTERED_DIRECTORY
        }
        SourceKind::OciArchive => {
            ensure!(
                path.is_file(),
                "registered OCI archive must be a regular file"
            );
            REGISTERED_OCI_ARCHIVE
        }
        SourceKind::File => {
            ensure!(path.is_file(), "registered source must be a regular file");
            REGISTERED_FILE
        }
    };
    let path = path
        .to_str()
        .context("local registration path must be UTF-8")?;
    Ok(format!("{prefix}{path}"))
}

pub fn registered_source(source: &str) -> Option<(SourceKind, &Path)> {
    let (kind, path) = [
        (SourceKind::Directory, REGISTERED_DIRECTORY),
        (SourceKind::OciArchive, REGISTERED_OCI_ARCHIVE),
        (SourceKind::File, REGISTERED_FILE),
    ]
    .into_iter()
    .find_map(|(kind, prefix)| source.strip_prefix(prefix).map(|path| (kind, path)))?;
    let path = Path::new(path);
    path.is_absolute().then_some((kind, path))
}

pub fn resolve_registered_source(source: &str) -> Result<(SourceKind, PathBuf)> {
    let (kind, registered) = registered_source(source).context(
        "target has no registered local source; supply an explicit discovery path or import an SBOM",
    )?;
    let resolved = registered
        .canonicalize()
        .context("resolving registered local source")?;
    ensure!(
        resolved == registered,
        "registered local source now resolves to a different path; register it again or supply an explicit trusted path"
    );
    Ok((kind, resolved))
}

pub(crate) async fn discover_configured_local(
    kind: SourceKind,
    source: &Path,
    provider: &Path,
    expected_sha256: &str,
    providers: &crate::provider_setup::LocalProviders,
) -> Result<Vec<u8>> {
    let binary_provider = matches!(kind, SourceKind::File)
        .then(|| providers.binary_signature_launcher())
        .flatten();
    capture_local(
        kind,
        source,
        provider,
        expected_sha256,
        None,
        binary_provider,
        providers.syft_memory_limit_mib,
    )
    .await
}

/// Inventory an operator-trusted local source. File size limits apply to
/// staged bytes. Syft expands archives with the calling user's permissions
/// and resources, subject to the child runtime deadline.
pub(crate) async fn discover_local(
    kind: SourceKind,
    source: &Path,
    provider: &Path,
    expected_sha256: &str,
    identity: Option<(&str, &str)>,
) -> Result<Vec<u8>> {
    capture_local(
        kind,
        source,
        provider,
        expected_sha256,
        identity,
        None,
        None,
    )
    .await
}

async fn capture_local(
    kind: SourceKind,
    source: &Path,
    provider: &Path,
    expected_sha256: &str,
    identity: Option<(&str, &str)>,
    binary_provider: Option<(&Path, &str)>,
    syft_memory_limit_mib: Option<std::num::NonZeroU16>,
) -> Result<Vec<u8>> {
    let source = source.to_path_buf();
    let provider = provider.to_path_buf();
    let expected_sha256 = expected_sha256.to_owned();
    let (_temp, working, executable, source, source_name, locks) =
        tokio::task::spawn_blocking(move || {
            let temp = tempfile::Builder::new()
                .prefix("ase-syft-")
                .tempdir()
                .context("creating Syft working directory")?;
            let working = temp
                .path()
                .canonicalize()
                .context("resolving Syft working directory")?;
            let mut source_name = None;
            let source = match kind {
                SourceKind::Directory => {
                    let directory = source
                        .canonicalize()
                        .context("resolving discovery directory")?;
                    ensure!(directory.is_dir(), "discovery source must be a directory");
                    directory
                }
                SourceKind::OciArchive => stage_oci_archive(&source, &working, LOCAL_FILE_LIMIT)?,
                SourceKind::File => {
                    let source = source.canonicalize().context("resolving discovery file")?;
                    let input_dir = working.join("input");
                    fs::create_dir(&input_dir).context("creating discovery input directory")?;
                    let filename = source.file_name().context("discovery file has no name")?;
                    let staged_name = if let Some(alias) = syft_manifest_alias(filename) {
                        source_name = Some(NPM_SHRINKWRAP);
                        OsStr::new(alias)
                    } else {
                        filename
                    };
                    let staged = input_dir.join(staged_name);
                    stage_local_file(&source, &staged, LOCAL_FILE_LIMIT, "discovery file")?;
                    if let Some(name) = source_name {
                        validate_json_lock(BufReader::new(File::open(&staged)?), name)?;
                    }
                    staged
                }
            };
            let executable =
                stage_verified_provider(&provider, &expected_sha256, &working, "syft")?;
            fs::write(working.join("syft.yaml"), SYFT_CONFIG)
                .context("writing Syft configuration")?;
            let locks = lockfiles::Lockfiles::capture(kind, &source, source_name)?;
            Ok::<_, anyhow::Error>((temp, working, executable, source, source_name, locks))
        })
        .await
        .context("preparing Syft discovery")??;
    let relative_input = identity.is_some() || matches!(kind, SourceKind::File);
    let input = if relative_input {
        Path::new(source.file_name().context("discovery source has no name")?)
    } else {
        &source
    };
    let mut command = syft_command(&executable, &working, kind, input, syft_memory_limit_mib);
    if relative_input {
        command.current_dir(source.parent().context("discovery source has no parent")?);
    }
    if let Some((source_name, revision)) = identity {
        command.args(["--source-name", source_name, "--source-version", revision]);
    } else if let Some(source_name) = source_name {
        command.args(["--source-name", source_name]);
    } else if matches!(kind, SourceKind::OciArchive) {
        command.args(["--source-name", "local-oci-archive"]);
    }
    let raw = run_bounded(&mut command, DISCOVERY_TIMEOUT, "syft").await?;
    let raw = tokio::task::spawn_blocking(move || locks.apply(raw)).await??;
    if let Some((launcher, digest)) = binary_provider {
        return crate::binary_identification::supplement(raw, &source, &working, launcher, digest)
            .await;
    }
    Ok(raw)
}

fn stage_oci_archive(archive: &Path, temp: &Path, byte_limit: u64) -> Result<PathBuf> {
    let archive = archive
        .canonicalize()
        .context("resolving local OCI archive")?;
    let path = temp.join("source.oci.tar");
    stage_local_file(&archive, &path, byte_limit, "OCI archive")?;
    Ok(path)
}

fn stage_local_file(source: &Path, path: &Path, byte_limit: u64, label: &str) -> Result<()> {
    // Check before opening to reject special files, then check the open file
    // before copying. The input path is trusted by the operator.
    ensure!(source.is_file(), "{label} must be a regular local file");
    let source = File::open(source).with_context(|| format!("opening local {label}"))?;
    let metadata = source
        .metadata()
        .with_context(|| format!("reading {label} metadata"))?;
    ensure!(metadata.is_file(), "{label} must be a regular local file");
    ensure!(
        (1..=byte_limit).contains(&metadata.len()),
        "{label} must contain 1 to {byte_limit} bytes"
    );
    let mut staged = File::create_new(path).with_context(|| format!("staging local {label}"))?;
    let mut bounded = source.take(byte_limit + 1);
    let copied = std::io::copy(&mut bounded, &mut staged)
        .with_context(|| format!("copying local {label}"))?;
    ensure!(
        (1..=byte_limit).contains(&copied),
        "{label} must contain 1 to {byte_limit} bytes"
    );
    Ok(())
}

pub(crate) fn stage_verified_provider(
    provider: &Path,
    expected_sha256: &str,
    temp: &Path,
    name: &'static str,
) -> Result<PathBuf> {
    // Execute the private copy so checking and opening an operator path are
    // never performed against two separate versions of the executable.
    let executable = temp.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
    let mut staged =
        File::create_new(&executable).with_context(|| format!("staging {name} executable"))?;
    copy_verified_provider(provider, expected_sha256, name, &mut staged)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        staged.set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    Ok(executable)
}

pub(crate) fn verify_provider(
    provider: &Path,
    expected_sha256: &str,
    name: &'static str,
) -> Result<()> {
    copy_verified_provider(provider, expected_sha256, name, &mut std::io::sink())
}

fn copy_verified_provider(
    provider: &Path,
    expected_sha256: &str,
    name: &'static str,
    destination: &mut impl Write,
) -> Result<()> {
    ensure!(
        provider.is_absolute(),
        "{name} executable path must be absolute"
    );
    ensure!(
        crate::input::is_sha256_hex(expected_sha256),
        "{name} SHA-256 must be exactly 64 hexadecimal characters"
    );
    let (_, digest) = crate::input::copy_and_hash(provider, PROVIDER_LIMIT, destination)
        .with_context(|| format!("reading or staging {name} executable"))?;
    ensure!(
        digest.eq_ignore_ascii_case(expected_sha256),
        "{name} executable SHA-256 did not match its configured digest"
    );
    Ok(())
}

fn syft_command(
    executable: &Path,
    temp: &Path,
    kind: SourceKind,
    path: &Path,
    memory_limit_mib: Option<std::num::NonZeroU16>,
) -> Command {
    let mut source = OsString::from(match kind {
        SourceKind::Directory => "dir:",
        SourceKind::OciArchive => "oci-archive:",
        SourceKind::File => "file:",
    });
    #[cfg(windows)]
    let path = dunce::simplified(path);
    source.push(path);
    let mut command = isolated_command(executable, temp);
    if let Some(limit) = memory_limit_mib {
        command.env("GOMEMLIMIT", format!("{limit}MiB"));
    }
    command
        .arg("scan")
        .arg(source)
        .arg("--config")
        .arg(temp.join("syft.yaml"))
        .args(["--output", "cyclonedx-json", "--quiet"]);
    command
}

pub(crate) fn isolated_command(executable: &Path, temp: &Path) -> Command {
    let mut command = Command::new(executable);
    command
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
    #[cfg(windows)]
    {
        command.env("APPDATA", temp).env("LOCALAPPDATA", temp);
        if let Some(root) =
            std::env::var_os("SystemRoot").filter(|root| Path::new(root).is_absolute())
        {
            command.env("SystemRoot", &root).env("WINDIR", root);
        }
    }
    command
}

pub(crate) async fn run_bounded(
    command: &mut Command,
    duration: Duration,
    provider: &'static str,
) -> Result<Vec<u8>> {
    let (stdout, status, diagnostics) =
        bounded_provider_output(command, duration, provider).await?;
    ensure!(
        status.success(),
        "{provider} failed with {status} and {diagnostics} bytes of diagnostics"
    );
    ensure!(!stdout.is_empty(), "{provider} returned no output");
    Ok(stdout)
}

pub(crate) async fn bounded_provider_output(
    command: &mut Command,
    duration: Duration,
    provider: &'static str,
) -> Result<(Vec<u8>, std::process::ExitStatus, usize)> {
    let mut child = command
        .spawn()
        .with_context(|| format!("starting verified {provider} executable"))?;
    let stdout = child
        .stdout
        .take()
        .with_context(|| format!("opening {provider} stdout"))?;
    let stderr = child
        .stderr
        .take()
        .with_context(|| format!("opening {provider} stderr"))?;
    let collected = timeout(duration, async {
        tokio::try_join!(
            read_bounded(stdout, STDOUT_LIMIT, "stdout", provider),
            read_bounded(stderr, STDERR_LIMIT, "stderr", provider),
            async {
                child
                    .wait()
                    .await
                    .with_context(|| format!("waiting for {provider}"))
            },
        )
    })
    .await
    .map_err(|_| anyhow!("{provider} exceeded its wall-time limit"))
    .flatten();
    let (stdout, stderr, status) = match collected {
        Ok(output) => output,
        Err(error) => {
            let _ = child.start_kill();
            let _ = timeout(Duration::from_secs(2), child.wait()).await;
            return Err(error);
        }
    };
    Ok((stdout, status, stderr.len()))
}

async fn read_bounded(
    stream: impl AsyncRead + Unpin,
    limit: usize,
    name: &'static str,
    provider: &'static str,
) -> Result<Vec<u8>> {
    let mut stream = stream.take((limit + 1) as u64);
    let mut bytes = Vec::new();
    stream
        .read_to_end(&mut bytes)
        .await
        .with_context(|| format!("reading {provider} {name}"))?;
    ensure!(bytes.len() <= limit, "{provider} exceeded its {name} limit");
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
        assert!(
            stage_verified_provider(&provider, &"0".repeat(64), working.path(), "syft").is_err()
        );
        let working = tempfile::tempdir()?;
        let digest = crate::input::sha256_hex(fs::read(&provider)?);
        let executable = stage_verified_provider(&provider, &digest, working.path(), "syft")?;
        fs::write(provider, b"changed after verification")?;
        assert_eq!(fs::read(executable)?, b"operator-supplied executable bytes");
        Ok(())
    }

    #[test]
    fn uses_a_local_directory_argument_without_shell_or_inherited_environment() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let target = temp.path().join("my project --config injected");
        let command = syft_command(
            &temp.path().join("syft"),
            temp.path(),
            SourceKind::Directory,
            &target,
            std::num::NonZeroU16::new(512),
        );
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
        assert!(
            command
                .as_std()
                .get_envs()
                .any(|(key, value)| key == "GOMEMLIMIT" && value == Some(OsStr::new("512MiB")))
        );
        Ok(())
    }

    #[test]
    fn stages_a_local_archive_and_pins_the_source_scheme() -> Result<()> {
        let input = tempfile::tempdir()?;
        let working = tempfile::tempdir()?;
        let archive = input.path().join("archive --config other.oci.tar");
        assert!(stage_oci_archive(input.path(), working.path(), 16).is_err());
        fs::write(&archive, [])?;
        assert!(stage_oci_archive(&archive, working.path(), 16).is_err());
        fs::write(&archive, [b'x'; 17])?;
        assert!(stage_oci_archive(&archive, working.path(), 16).is_err());
        fs::write(&archive, b"archive fixture")?;
        let staged = stage_oci_archive(&archive, working.path(), 16)?;
        fs::write(&archive, b"new content")?;
        assert_eq!(fs::read(&staged)?, b"archive fixture");
        let command = syft_command(
            &working.path().join("syft"),
            working.path(),
            SourceKind::OciArchive,
            &staged,
            None,
        );
        assert_eq!(
            command.as_std().get_args().nth(1),
            Some(OsStr::new(&format!("oci-archive:{}", staged.display())))
        );
        assert!(
            command
                .as_std()
                .get_envs()
                .all(|(key, _)| key != "GOMEMLIMIT")
        );
        Ok(())
    }

    #[tokio::test]
    async fn bounds_provider_output() -> Result<()> {
        assert_eq!(
            read_bounded(&b"1234"[..], 4, "stdout", "syft").await?,
            b"1234"
        );
        assert!(
            read_bounded(&b"12345"[..], 4, "stderr", "syft")
                .await
                .is_err()
        );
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
        let result = run_bounded(&mut command, Duration::from_millis(20), "syft").await;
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
        let raw = discover_local(
            SourceKind::Directory,
            fixture.path(),
            Path::new(&provider),
            &digest,
            None,
        )
        .await?;
        let inventory = crate::inventory::parse_cyclonedx(&raw)?;
        assert!(
            inventory
                .components
                .iter()
                .any(|component| component.purl.as_deref() == Some("pkg:npm/is-number@7.0.0"))
        );
        Ok(())
    }

    #[tokio::test]
    #[ignore = "requires verified Syft and local Debian package inventory fixtures"]
    async fn discovers_a_trusted_oci_archive_and_rootfs_with_real_syft() -> Result<()> {
        let provider = std::env::var("ASE_TEST_SYFT_EXE")?;
        let digest = std::env::var("ASE_TEST_SYFT_SHA256")?;
        let archive = std::env::var("ASE_TEST_OCI_ARCHIVE")?;
        let rootfs = std::env::var("ASE_TEST_ROOTFS")?;

        let archive_bom = discover_local(
            SourceKind::OciArchive,
            Path::new(&archive),
            Path::new(&provider),
            &digest,
            None,
        )
        .await?;
        let rootfs_bom = discover_local(
            SourceKind::Directory,
            Path::new(&rootfs),
            Path::new(&provider),
            &digest,
            None,
        )
        .await?;
        let archive_inventory = crate::inventory::parse_cyclonedx(&archive_bom)?;
        assert!(
            archive_inventory
                .subject
                .as_ref()
                .is_some_and(|subject| subject.component_type == "container")
        );
        let rootfs_inventory = crate::inventory::parse_cyclonedx(&rootfs_bom)?;
        for inventory in [archive_inventory, rootfs_inventory] {
            assert!(inventory.components.iter().any(|component| {
                component.purl.as_deref()
                    == Some("pkg:deb/debian/ca-certificates@20230311?arch=all&distro=debian-12")
            }));
        }
        Ok(())
    }
}
