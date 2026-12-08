use anyhow::{Context, Result, ensure};
use oci_spec::{
    distribution::Reference,
    image::{Descriptor, ImageIndex, ImageManifest, MediaType},
};
use reqwest::{Client, header::ACCEPT};
use sha2::{Digest, Sha256};

use crate::input::{read_json, read_response};

const METADATA_LIMIT: usize = 1024 * 1024;

pub(super) async fn inventory(client: &Client, image: &str) -> Result<Vec<u8>> {
    let reference: Reference = image.parse().context("invalid OCI image reference")?;
    let digest = reference
        .digest()
        .context("register the image by digest to acquire its published SBOM")?;
    let base = format!(
        "https://{}/v2/{}",
        registry_host(&reference),
        reference.repository()
    );
    acquire(client, &base, digest).await
}

async fn acquire(client: &Client, base: &str, subject: &str) -> Result<Vec<u8>> {
    let index: ImageIndex = read_json(
        client
            .get(format!("{base}/referrers/{subject}"))
            .header(ACCEPT, MediaType::ImageIndex.as_ref()),
        METADATA_LIMIT,
    )
    .await?;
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
    let descriptor = candidates
        .next()
        .context("no supported SPDX or CycloneDX JSON SBOM on the returned referrers page")?;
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
    verified_content(client, base, "blobs", layer, crate::MAX_SBOM_BYTES).await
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
        raw.len() as u64 == descriptor.size() && format!("{:x}", Sha256::digest(&raw)) == digest,
        "OCI content failed size or digest verification"
    );
    Ok(raw)
}

pub(super) async fn tags(
    client: &Client,
    source: &str,
    reference: &Reference,
    after: Option<&str>,
) -> Result<serde_json::Value> {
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
    let tags = response.tags.unwrap_or_default();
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
    Ok(
        serde_json::json!({"source":source,"after_tag":after,"next_after_tag":next,"sources":sources}),
    )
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
    let digest = format!("sha256:{:x}", Sha256::digest(&raw));
    Ok(reference.clone_with_digest(digest))
}

fn registry_host(reference: &Reference) -> &str {
    if reference.registry() == "docker.io" {
        "registry-1.docker.io"
    } else {
        reference.registry()
    }
}
