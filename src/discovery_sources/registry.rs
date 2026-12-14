use anyhow::{Context, Result, ensure};
use oci_spec::{
    distribution::Reference,
    image::{Descriptor, ImageIndex, ImageManifest, MediaType},
};
use reqwest::{Client, header::ACCEPT};

use crate::input::{read_json, read_response, read_response_body};
use crate::provider_setup::{LocalProvider, LocalProviders};
use crate::store::InventoryOrigin;
use std::io::Read;

const METADATA_LIMIT: usize = 1024 * 1024;

pub(super) async fn inventory(
    client: &Client,
    image: &str,
    providers: Option<&LocalProviders>,
) -> Result<(Vec<u8>, InventoryOrigin)> {
    let reference: Reference = image.parse().context("invalid OCI image reference")?;
    let digest = reference
        .digest()
        .context("register the image by digest to acquire its published SBOM")?;
    let base = format!(
        "https://{}/v2/{}",
        registry_host(&reference),
        reference.repository()
    );
    if let Some(document) = acquire(client, &base, digest).await? {
        return Ok((document, InventoryOrigin::Import));
    }
    let syft = providers
        .context(
            "no published SBOM; authorize the pinned local Syft provider to inspect image layers",
        )?
        .executable(LocalProvider::Syft, None, None)?;
    let raw = tokio::time::timeout(
        std::time::Duration::from_secs(300),
        image_inventory(client, &base, image, digest, syft),
    )
    .await
    .context("OCI inventory generation timed out")??;
    Ok((raw, InventoryOrigin::Syft))
}

async fn acquire(client: &Client, base: &str, subject: &str) -> Result<Option<Vec<u8>>> {
    let response = client
        .get(format!("{base}/referrers/{subject}"))
        .header(ACCEPT, MediaType::ImageIndex.as_ref())
        .send()
        .await
        .map_err(reqwest::Error::without_url)?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    ensure!(
        !response.headers().contains_key(reqwest::header::LINK),
        "paginated referrers require explicit SBOM selection"
    );
    let index = ImageIndex::from_reader(&read_response_body(response, METADATA_LIMIT).await?[..])?;
    ensure!(
        index.schema_version() == 2,
        "unsupported OCI referrers index"
    );
    let mut candidates = index.manifests().iter().filter(|d| {
        d.media_type() == &MediaType::ImageManifest
            && d.artifact_type().as_ref().is_some_and(|t| {
                matches!(
                    t.as_ref(),
                    "application/spdx+json" | "application/vnd.cyclonedx+json"
                )
            })
    });
    let Some(descriptor) = candidates.next() else {
        return Ok(None);
    };
    ensure!(
        candidates.next().is_none(),
        "multiple supported SBOMs returned for this image; select and import the intended document"
    );
    let raw = verified_content(client, base, "manifests", descriptor, METADATA_LIMIT).await?;
    let manifest = ImageManifest::from_reader(&raw[..])?;
    ensure!(
        manifest.schema_version() == 2
            && manifest
                .subject()
                .as_ref()
                .is_some_and(|d| d.digest().to_string() == subject)
            && manifest.artifact_type() == descriptor.artifact_type(),
        "SBOM manifest does not describe the requested image"
    );
    let [layer] = manifest.layers().as_slice() else {
        anyhow::bail!("expected one SBOM document in the manifest");
    };
    ensure!(
        Some(layer.media_type()) == manifest.artifact_type().as_ref(),
        "SBOM layer media type differs from its artifact type"
    );
    verified_content(client, base, "blobs", layer, crate::MAX_SBOM_BYTES)
        .await
        .map(Some)
}

async fn image_inventory(
    client: &Client,
    base: &str,
    image: &str,
    subject: &str,
    syft: (&std::path::Path, &str),
) -> Result<Vec<u8>> {
    const IMAGE_BYTES: usize = 256 * 1024 * 1024;
    const EXPANDED_BYTES: u64 = 512 * 1024 * 1024;
    let digest = subject
        .strip_prefix("sha256:")
        .context("image requires a SHA-256 manifest digest")?;
    let raw = read_response(client.get(format!("{base}/manifests/{subject}"))
        .header(ACCEPT, "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"), METADATA_LIMIT).await?;
    ensure!(
        crate::input::sha256_hex(&raw) == digest,
        "image manifest digest mismatch"
    );
    let manifest = ImageManifest::from_reader(&raw[..])
        .context("select a single platform image manifest by digest")?;
    ensure!(
        manifest.schema_version() == 2
            && manifest.artifact_type().is_none()
            && manifest.subject().is_none()
            && manifest.layers().len() <= 128,
        "unsupported image manifest"
    );
    ensure!(
        matches!(
            manifest.config().media_type().as_ref(),
            "application/vnd.oci.image.config.v1+json"
                | "application/vnd.docker.container.image.v1+json"
        ),
        "unsupported image configuration"
    );
    let temp = tempfile::tempdir()?;
    let archive = temp.path().join("image.tar");
    let mut tar = tar::Builder::new(std::fs::File::create_new(&archive)?);
    let manifest_type = manifest
        .media_type()
        .as_ref()
        .map(|value| value.as_ref())
        .unwrap_or("application/vnd.oci.image.manifest.v1+json");
    let index = serde_json::json!({"schemaVersion":2, "manifests":[{"mediaType":manifest_type, "digest":subject, "size":raw.len()}]});
    append_blob(&mut tar, "index.json", &serde_json::to_vec(&index)?)?;
    append_blob(&mut tar, "oci-layout", br#"{"imageLayoutVersion":"1.0.0"}"#)?;
    append_blob(&mut tar, &format!("blobs/sha256/{digest}"), &raw)?;
    let mut remaining = IMAGE_BYTES;
    let mut expanded = EXPANDED_BYTES;
    let config = manifest.config();
    let bytes = verified_content(client, base, "blobs", config, METADATA_LIMIT).await?;
    append_blob(
        &mut tar,
        &format!(
            "blobs/sha256/{}",
            config
                .as_digest_sha256()
                .context("expected SHA-256 configuration")?
        ),
        &bytes,
    )?;
    let mut written = std::collections::HashMap::new();
    for layer in manifest.layers() {
        let media = layer.media_type().as_ref();
        let compressed = match media {
            "application/vnd.oci.image.layer.v1.tar" => false,
            "application/vnd.oci.image.layer.v1.tar+gzip"
            | "application/vnd.docker.image.rootfs.diff.tar.gzip" => true,
            _ => anyhow::bail!("unsupported image layer type"),
        };
        let hash = layer.as_digest_sha256().context("expected SHA-256 layer")?;
        // The archive stores each blob once, but every reference counts against both limits.
        let size = if let Some(&(length, gzip, size)) = written.get(hash) {
            ensure!(
                length == layer.size() && gzip == compressed,
                "conflicting OCI layer descriptors"
            );
            size
        } else {
            let bytes = verified_content(client, base, "blobs", layer, remaining).await?;
            let size = if compressed {
                let decoder = flate2::read::MultiGzDecoder::new(&bytes[..]);
                std::io::copy(&mut decoder.take(expanded + 1), &mut std::io::sink())?
            } else {
                bytes.len() as u64
            };
            append_blob(&mut tar, &format!("blobs/sha256/{hash}"), &bytes)?;
            written.insert(hash, (layer.size(), compressed, size));
            size
        };
        remaining = remaining
            .checked_sub(usize::try_from(layer.size())?)
            .context("OCI descriptor exceeds its size limit")?;
        expanded = expanded
            .checked_sub(size)
            .context("expanded image exceeds its size limit")?;
    }
    tar.into_inner()?;
    crate::discovery::discover_local(
        crate::discovery::SourceKind::OciArchive,
        &archive,
        syft.0,
        syft.1,
        Some((image, subject)),
    )
    .await
}

fn append_blob(archive: &mut tar::Builder<std::fs::File>, path: &str, bytes: &[u8]) -> Result<()> {
    let mut header = tar::Header::new_ustar();
    header.set_size(bytes.len() as u64);
    header.set_mode(0o600);
    archive.append_data(&mut header, path, bytes)?;
    Ok(())
}

async fn verified_content(
    client: &Client,
    base: &str,
    collection: &str,
    descriptor: &Descriptor,
    limit: usize,
) -> Result<Vec<u8>> {
    let digest = descriptor
        .as_digest_sha256()
        .context("expected a SHA-256 OCI content digest")?;
    ensure!(
        descriptor.size() <= limit as u64,
        "OCI descriptor exceeds its size limit"
    );
    let request = client
        .get(format!("{base}/{collection}/sha256:{digest}"))
        .header(ACCEPT, descriptor.media_type().as_ref());
    let raw = read_response(request, descriptor.size() as usize).await?;
    ensure!(
        raw.len() as u64 == descriptor.size() && crate::input::sha256_hex(&raw) == digest,
        "OCI content failed size or digest verification"
    );
    Ok(raw)
}

pub(super) async fn tags<'a>(
    client: &Client,
    source: &'a str,
    reference: &Reference,
    after: Option<&'a str>,
) -> Result<super::CatalogPage<'a>> {
    #[derive(serde::Deserialize)]
    struct Tags {
        name: String,
        tags: Option<Vec<String>>,
    }
    let base = format!(
        "https://{}/v2/{}/tags/list",
        registry_host(reference),
        reference.repository()
    );
    let mut url = reqwest::Url::parse(&base)?;
    url.query_pairs_mut()
        .append_pair("n", &super::PAGE_SIZE.to_string());
    if let Some(last) = after {
        ensure!(super::segment(last), "invalid registry tag cursor");
        url.query_pairs_mut().append_pair("last", last);
    }
    let response: Tags = read_json(client.get(url), METADATA_LIMIT).await?;
    ensure!(
        response.name == reference.repository(),
        "registry returned tags for another repository"
    );
    let mut tags = response.tags.unwrap_or_default();
    ensure!(
        tags.len() <= super::PAGE_SIZE,
        "unexpected registry page size"
    );
    let mut sources = Vec::new();
    for tag in &tags {
        ensure!(super::segment(tag), "invalid registry tag");
        let image: Reference =
            format!("{}/{}:{tag}", reference.registry(), reference.repository()).parse()?;
        sources.push(format!("container:{image}"));
    }
    // Some registries impose a smaller page size than requested.
    let next = tags.last();
    ensure!(
        next.is_none() || next.map(String::as_str) != after,
        "registry returned an unchanged continuation"
    );
    Ok(super::CatalogPage::Tags {
        after_tag: after,
        next_after_tag: tags.pop(),
        source,
        sources,
    })
}

pub(super) async fn resolve_tag(client: &Client, reference: &Reference) -> Result<Reference> {
    ensure!(
        reference.digest().is_none(),
        "image already includes a content digest"
    );
    let tag = reference.tag().context("expected a registry tag")?;
    let url = format!(
        "https://{}/v2/{}/manifests/{tag}",
        registry_host(reference),
        reference.repository()
    );
    let accepted = concat!(
        "application/vnd.oci.image.manifest.v1+json, ",
        "application/vnd.oci.image.index.v1+json, ",
        "application/vnd.docker.distribution.manifest.v2+json, ",
        "application/vnd.docker.distribution.manifest.list.v2+json"
    );
    let raw = read_response(client.get(url).header(ACCEPT, accepted), METADATA_LIMIT).await?;
    ensure!(
        ImageIndex::from_reader(&raw[..]).is_ok_and(|i| i.schema_version() == 2)
            || ImageManifest::from_reader(&raw[..]).is_ok_and(|m| m.schema_version() == 2),
        "registry returned an unsupported image manifest"
    );
    let digest = format!("sha256:{}", crate::input::sha256_hex(&raw));
    Ok(reference.clone_with_digest(digest))
}

fn registry_host(reference: &Reference) -> &str {
    if reference.registry() == "docker.io" {
        "registry-1.docker.io"
    } else {
        reference.registry()
    }
}
