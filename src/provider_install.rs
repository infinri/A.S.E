use std::fs::{self, File};
use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use flate2::read::GzDecoder;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use crate::provider_setup::LocalProvider;

const ARCHIVE_LIMIT: u64 = 64 * 1024 * 1024;
const EXECUTABLE_LIMIT: u64 = 128 * 1024 * 1024;
const TAR_LIMIT: u64 = 160 * 1024 * 1024;
const COPY_LIMIT: Duration = Duration::from_secs(180);

#[derive(Clone, Copy)]
enum ArchiveKind {
    TarGz,
    Zip,
}

struct Release<'a> {
    provider: LocalProvider,
    version: &'static str,
    platform: &'static str,
    archive: ArchiveKind,
    archive_sha256: &'a str,
}

impl Release<'_> {
    fn file_name(&self) -> String {
        let ext = match self.archive {
            ArchiveKind::TarGz => "tar.gz",
            ArchiveKind::Zip => "zip",
        };
        format!(
            "{}_{}_{}.{ext}",
            self.provider.name(),
            self.version,
            self.platform,
        )
    }

    fn url(&self) -> String {
        format!(
            "https://github.com/anchore/{}/releases/download/v{}/{}",
            self.provider.name(),
            self.version,
            self.file_name(),
        )
    }

    fn executable_suffix(&self) -> &'static str {
        match self.archive {
            ArchiveKind::TarGz => "",
            ArchiveKind::Zip => ".exe",
        }
    }

    fn executable_name(&self) -> String {
        format!("{}{}", self.provider.name(), self.executable_suffix())
    }

    fn destination_name(&self) -> String {
        format!(
            "{}-{}{}",
            self.provider.name(),
            self.version,
            self.executable_suffix()
        )
    }
}

fn release(provider: LocalProvider, os: &str, arch: &str) -> Result<Release<'static>> {
    use LocalProvider::{Grype, Syft};

    // SHA-256 from the checksums assets of these specific Anchore releases.
    // Update the version, pins, and real-asset qualification together.
    let version = match provider {
        Syft => "1.57.2",
        Grype => "0.122.0",
    };
    let (platform, digest) = match (provider, os, arch) {
        (Syft, "linux", "x86_64") => (
            "linux_amd64",
            "ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b",
        ),
        (Syft, "linux", "aarch64") => (
            "linux_arm64",
            "8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6",
        ),
        (Syft, "macos", "x86_64") => (
            "darwin_amd64",
            "73c6100bc43fbcc1c99aed3428d859c6289c4076be7e296dde7e427324c15908",
        ),
        (Syft, "macos", "aarch64") => (
            "darwin_arm64",
            "38afbcc03a9d9afac2d7572432fd2c435e051e03930582ea90f4710ffb515224",
        ),
        (Syft, "windows", "x86_64") => (
            "windows_amd64",
            "0a10e03ffd124c304fd7e7491262dba2e5f68eb12378b106d7525146675b2e3a",
        ),
        (Syft, "windows", "aarch64") => (
            "windows_arm64",
            "7f3cace29c2a7d2478de834aaa42663b8dbf82c9e8abc6a0917b437584ea54e1",
        ),
        (Grype, "linux", "x86_64") => (
            "linux_amd64",
            "e697e6f7224637df87e267e4318cc027feae99a8e1b80280241d32b9ee5d4920",
        ),
        (Grype, "linux", "aarch64") => (
            "linux_arm64",
            "7ebb44a7e69f8ca2491040e140a802117b2bf3ca8360d3856b3e0b9fe79962c4",
        ),
        (Grype, "macos", "x86_64") => (
            "darwin_amd64",
            "26a121b7264882785464a95452036bb93cb6dd4ddba380592d3169025e1b1501",
        ),
        (Grype, "macos", "aarch64") => (
            "darwin_arm64",
            "ca8907493c82181b0ceb6fe782ebdcb98b30dcd477319aaad7be89aa7590461b",
        ),
        (Grype, "windows", "x86_64") => (
            "windows_amd64",
            "617017fbf9078bb9dff57c04c9e59e4dd7b9c93f861640e136fdd5af20263891",
        ),
        _ => bail!("no pinned {} release for {os}/{arch}", provider.name()),
    };
    Ok(Release {
        provider,
        version,
        platform,
        archive: if os == "windows" {
            ArchiveKind::Zip
        } else {
            ArchiveKind::TarGz
        },
        archive_sha256: digest,
    })
}

pub async fn install(
    provider: LocalProvider,
    directory: PathBuf,
    archive: Option<PathBuf>,
    allow_download: bool,
) -> Result<Value> {
    ensure!(
        archive.is_some() != allow_download,
        "choose a local archive or authorize download"
    );
    let release = release(provider, std::env::consts::OS, std::env::consts::ARCH)?;
    let downloaded = if archive.is_none() {
        Some(download(&release).await?)
    } else {
        None
    };
    tokio::task::spawn_blocking(move || {
        let file = match (archive, downloaded) {
            (Some(path), None) => stage_local_archive(&path)?,
            (None, Some(file)) => file,
            _ => unreachable!("installation selects one archive source"),
        };
        publish(&release, &directory, file)
    })
    .await
    .context("installing provider")?
}

fn stage_local_archive(path: &Path) -> Result<File> {
    ensure!(
        path.is_file(),
        "provider release archive must be a regular file"
    );
    let source = File::open(path).context("opening provider release archive")?;
    let metadata = source.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() <= ARCHIVE_LIMIT,
        "provider release archive exceeds the 64 MiB archive limit"
    );
    let mut staged = tempfile::tempfile().context("staging provider release archive")?;
    let written = io::copy(&mut source.take(ARCHIVE_LIMIT + 1), &mut staged)
        .context("copying provider release archive")?;
    ensure!(
        written <= ARCHIVE_LIMIT,
        "provider release archive exceeds 64 MiB"
    );
    Ok(staged)
}

fn official_asset(url: &reqwest::Url) -> bool {
    url.scheme() == "https"
        && url.port_or_known_default() == Some(443)
        && url.username().is_empty()
        && url.password().is_none()
        && matches!(
            url.host_str(),
            Some("github.com" | "release-assets.githubusercontent.com")
        )
}

async fn download(release: &Release<'_>) -> Result<File> {
    let client = reqwest::Client::builder()
        .https_only(true)
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(30))
        .timeout(COPY_LIMIT)
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() <= 2 && official_asset(attempt.url()) {
                attempt.follow()
            } else {
                attempt.error("provider release redirected outside approved GitHub hosts")
            }
        }))
        .build()
        .context("building provider download client")?;
    let mut response = client
        .get(release.url())
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(reqwest::Error::without_url)
        .with_context(|| format!("downloading {}", release.file_name()))?;
    ensure!(
        response
            .content_length()
            .is_none_or(|len| len <= ARCHIVE_LIMIT),
        "provider release download exceeds 64 MiB"
    );

    let mut file = tokio::fs::File::from_std(tempfile::tempfile()?);
    let mut total = 0;
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(reqwest::Error::without_url)?
    {
        total += chunk.len() as u64;
        ensure!(
            total <= ARCHIVE_LIMIT,
            "provider release download exceeds 64 MiB"
        );
        file.write_all(&chunk).await?;
    }
    file.flush().await?;
    Ok(file.into_std().await)
}

fn publish(release: &Release<'_>, directory: &Path, mut archive: File) -> Result<Value> {
    archive.rewind()?;
    let mut digest = Sha256::new();
    let size = io::copy(&mut (&mut archive).take(ARCHIVE_LIMIT + 1), &mut digest)?;
    ensure!(
        size <= ARCHIVE_LIMIT,
        "provider release archive exceeds 64 MiB"
    );
    ensure!(
        format!("{:x}", digest.finalize()) == release.archive_sha256,
        "{} release archive SHA-256 did not match the pinned digest",
        release.file_name()
    );
    archive.rewind()?;

    fs::create_dir_all(directory).context("creating provider install directory")?;
    let directory = directory
        .canonicalize()
        .context("resolving provider install directory")?;
    let destination = directory.join(release.destination_name());
    let destination_text = destination
        .to_str()
        .context("provider install path must be UTF-8")?;
    let mut staged = tempfile::NamedTempFile::new_in(directory)
        .context("staging verified provider executable")?;
    let executable = release.executable_name();
    match release.archive {
        ArchiveKind::TarGz => extract_tar(archive, &executable, staged.as_file_mut())?,
        ArchiveKind::Zip => extract_zip(archive, &executable, staged.as_file_mut())?,
    }

    staged.as_file_mut().rewind()?;
    let mut digest = Sha256::new();
    io::copy(staged.as_file_mut(), &mut digest)?;
    let executable_sha256 = format!("{:x}", digest.finalize());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        staged
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o700))?;
    }
    staged.as_file().sync_all()?;
    if let Err(error) = staged.persist_noclobber(&destination) {
        ensure!(
            error.error.kind() == io::ErrorKind::AlreadyExists
                && fs::symlink_metadata(&destination)?.is_file(),
            "could not publish verified provider executable"
        );
        crate::discovery::verify_provider(
            &destination,
            &executable_sha256,
            release.provider.name(),
        )?;
    }

    Ok(json!({
        "provider": release.provider.name(),
        "version": release.version,
        "archive": release.file_name(),
        "archive_sha256": release.archive_sha256,
        "provider_config": {"executable": destination_text, "sha256": executable_sha256},
        "grype_cache_required": matches!(release.provider, LocalProvider::Grype),
    }))
}

fn extract_tar(archive: File, executable: &str, dest: &mut File) -> Result<()> {
    let mut archive = tar::Archive::new(GzDecoder::new(archive).take(TAR_LIMIT));
    let mut found = false;
    for entry in archive.entries()?.raw(true) {
        let mut entry = entry?;
        if entry.path_bytes() != executable.as_bytes() {
            continue;
        }
        ensure!(
            !found && entry.header().entry_type().is_file(),
            "provider archive must contain exactly one regular {executable} entry"
        );
        let size = entry.size();
        copy_executable(&mut entry, size, dest)?;
        found = true;
    }
    ensure!(found, "provider archive is missing {executable}");
    ensure!(
        archive.into_inner().limit() > 0,
        "expanded provider archive exceeded 160 MiB"
    );
    Ok(())
}

fn extract_zip(archive: File, executable: &str, dest: &mut File) -> Result<()> {
    let mut archive = zip::ZipArchive::new(archive)?;
    let mut entry = archive
        .by_name(executable)
        .context("provider archive is missing its executable")?;
    ensure!(
        entry.name_raw() == executable.as_bytes()
            && entry.is_file()
            && !entry.is_symlink()
            && entry
                .unix_mode()
                .is_none_or(|mode| matches!(mode & 0o170000, 0 | 0o100000)),
        "provider archive executable must be a regular root-level entry"
    );
    let size = entry.size();
    copy_executable(&mut entry, size, dest)
}

fn copy_executable(data: &mut impl Read, size: u64, dest: &mut File) -> Result<()> {
    ensure!(
        (1..=EXECUTABLE_LIMIT).contains(&size),
        "provider executable must contain 1 byte to 128 MiB"
    );
    let copied = io::copy(&mut data.take(size + 1), dest)?;
    ensure!(
        copied == size,
        "provider executable size did not match the archive"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};

    fn tar(entries: &[(&str, &[u8], tar::EntryType)]) -> Result<Vec<u8>> {
        let mut tar = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::fast()));
        for (path, bytes, kind) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_path(path)?;
            header.set_size(bytes.len() as u64);
            header.set_entry_type(*kind);
            header.set_mode(0o777);
            header.set_cksum();
            tar.append(&header, *bytes)?;
        }
        Ok(tar.into_inner()?.finish()?)
    }

    fn archive_file(bytes: &[u8]) -> Result<File> {
        use std::io::Write;
        let mut file = tempfile::tempfile()?;
        file.write_all(bytes)?;
        Ok(file)
    }

    #[test]
    fn refuses_unpinned_release_and_preserves_existing_installation() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let release = release(LocalProvider::Syft, "linux", "x86_64")?;
        let bytes = tar(&[
            ("syft", b"fixture executable", tar::EntryType::Regular),
            ("extra", b"fixture extra", tar::EntryType::Regular),
        ])?;
        assert!(publish(&release, dir.path(), archive_file(&bytes)?).is_err());
        assert_eq!(fs::read_dir(dir.path())?.count(), 0);
        let pin = format!("{:x}", Sha256::digest(&bytes));
        let release = Release {
            archive_sha256: &pin,
            ..release
        };
        let output = publish(&release, dir.path(), archive_file(&bytes)?)?;
        let path = dir.path().join(release.destination_name());
        assert_eq!(fs::read(&path)?, b"fixture executable");
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        assert_eq!(
            output["provider_config"]["executable"],
            json!(path.canonicalize()?)
        );
        assert_eq!(
            output["provider_config"]["sha256"],
            format!("{:x}", Sha256::digest(b"fixture executable"))
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o700);
        }

        let replacement = tar(&[("syft", b"replacement", tar::EntryType::Regular)])?;
        let pin = format!("{:x}", Sha256::digest(&replacement));
        let release = Release {
            archive_sha256: &pin,
            ..release
        };
        assert!(publish(&release, dir.path(), archive_file(&replacement)?).is_err());
        assert_eq!(fs::read(&path)?, b"fixture executable");
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn extracts_only_an_expected_regular_root_entry_in_tar_and_zip() -> Result<()> {
        use std::io::Write;
        let invalid = [
            vec![("subdir/syft", b"nested".as_slice(), tar::EntryType::Regular)],
            vec![("syft", b"".as_slice(), tar::EntryType::Symlink)],
            vec![
                ("syft", b"first".as_slice(), tar::EntryType::Regular),
                ("syft", b"second".as_slice(), tar::EntryType::Regular),
            ],
        ];
        for entries in invalid {
            let mut dest = tempfile::tempfile()?;
            assert!(extract_tar(archive_file(&tar(&entries)?)?, "syft", &mut dest).is_err());
        }

        let mut zip = zip::ZipWriter::new(tempfile::tempfile()?);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        zip.start_file("subdir/syft.exe", options)?;
        zip.write_all(b"wrong entry")?;
        zip.start_file("syft.exe", options)?;
        zip.write_all(b"expected entry")?;
        let mut dest = tempfile::tempfile()?;
        extract_zip(zip.finish()?, "syft.exe", &mut dest)?;
        dest.rewind()?;
        let mut contents = Vec::new();
        dest.read_to_end(&mut contents)?;
        assert_eq!(contents, b"expected entry");

        let mut zip = zip::ZipWriter::new(tempfile::tempfile()?);
        zip.add_symlink("syft.exe", "another.exe", options)?;
        assert!(extract_zip(zip.finish()?, "syft.exe", &mut tempfile::tempfile()?).is_err());
        Ok(())
    }

    #[test]
    fn restricts_release_redirects_to_expected_https_authorities() -> Result<()> {
        for host in ["github.com", "release-assets.githubusercontent.com"] {
            assert!(official_asset(&format!("https://{host}/asset").parse()?));
        }
        for url in [
            "http://github.com/asset",
            "https://github.com:8443/asset",
            "https://github.com.example/asset",
            "https://secret@github.com/asset",
            "https://127.0.0.1/asset",
        ] {
            assert!(!official_asset(&url.parse()?));
        }
        assert!(release(LocalProvider::Grype, "windows", "aarch64").is_err());
        assert_eq!(
            release(LocalProvider::Syft, "windows", "aarch64")?.file_name(),
            "syft_1.57.2_windows_arm64.zip"
        );
        Ok(())
    }
}
