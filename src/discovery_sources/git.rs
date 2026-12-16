use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::io::Write;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use git2::{ObjectType, Oid, Repository, RepositoryInitOptions};
use gix_packetline::{PacketLineRef, blocking_io::encode, decode};
use reqwest::{Client, header};
use sha2::{Digest, Sha256};

use crate::discovery::{NPM_SHRINKWRAP, syft_manifest_alias, validate_json_lock};
use crate::input::read_response;
use crate::provider_setup::{LocalProvider, LocalProviders};

mod pack;

fn packet<'a>(remaining: &mut &'a [u8]) -> Result<PacketLineRef<'a>> {
    let decode::Stream::Complete {
        line,
        bytes_consumed,
    } = decode::streaming(remaining)?
    else {
        anyhow::bail!("incomplete Git packet");
    };
    *remaining = &remaining[bytes_consumed..];
    Ok(line)
}

fn advertised_head(mut bytes: &[u8]) -> Result<Oid> {
    ensure!(
        packet(&mut bytes)?.as_slice() == Some(b"# service=git-upload-pack\n")
            && packet(&mut bytes)? == PacketLineRef::Flush,
        "expected Git smart HTTP advertisement"
    );
    let first = packet(&mut bytes)?.as_slice().context("missing Git HEAD")?;
    let (reference, capabilities) = first.split_at_checked(45).context("missing Git HEAD")?;
    ensure!(
        reference.ends_with(b" HEAD")
            && capabilities.first() == Some(&0)
            && capabilities[1..]
                .split(u8::is_ascii_whitespace)
                .any(|s| s == b"shallow"),
        "expected a SHA-1 default HEAD with shallow fetch support"
    );
    Ok(Oid::from_str(std::str::from_utf8(&reference[..40])?)?)
}

pub(super) async fn inventory(
    client: &Client,
    url: &str,
    providers: &LocalProviders,
) -> Result<Vec<u8>> {
    let (exe, digest) = providers.executable(LocalProvider::Syft, None, None)?;
    let basic = match (
        std::env::var_os("ASE_GIT_USERNAME"),
        std::env::var_os("ASE_GIT_PASSWORD"),
    ) {
        (None, None) => None,
        (Some(username), Some(password)) => {
            let username = username
                .into_string()
                .map_err(|_| anyhow::anyhow!("invalid Git username"))?;
            let password = password
                .into_string()
                .map_err(|_| anyhow::anyhow!("invalid Git password"))?;
            ensure!(
                !username.is_empty()
                    && username.len() <= 255
                    && !username.contains(':')
                    && !username.chars().any(char::is_control)
                    && !password.is_empty()
                    && password.len() <= 16384
                    && !password.chars().any(char::is_control),
                "invalid Git credentials"
            );
            Some((username, password))
        }
        _ => anyhow::bail!(
            "provide both ASE_GIT_USERNAME and ASE_GIT_PASSWORD for Git Basic authentication"
        ),
    };
    let authorize = |request: reqwest::RequestBuilder| match &basic {
        Some((username, password)) => request.basic_auth(username, Some(password)),
        None => request,
    };
    let url = url.trim_end_matches('/');
    let ad = read_response(
        authorize(client.get(format!("{url}/info/refs?service=git-upload-pack"))),
        4 * 1024 * 1024,
    )
    .await?;
    let head = advertised_head(&ad)?;
    let mut body = Vec::new();
    encode::text_to_write(format!("want {head}").as_bytes(), &mut body)?;
    encode::text_to_write(b"deepen 1", &mut body)?;
    encode::flush_to_write(&mut body)?;
    encode::text_to_write(b"done", &mut body)?;
    let response = read_response(
        authorize(client.post(format!("{url}/git-upload-pack")))
            .header(
                header::CONTENT_TYPE,
                "application/x-git-upload-pack-request",
            )
            .header(header::ACCEPT, "application/x-git-upload-pack-result")
            .body(body),
        64 * 1024 * 1024,
    )
    .await?;
    let temp = tempfile::tempdir()?;
    let (temp, manifests) = tokio::task::spawn_blocking(move || -> Result<_> {
        let mut remaining = response.as_slice();
        let mut next = packet(&mut remaining)?;
        if next.as_slice().is_some_and(|s| {
            s.strip_suffix(b"\n").unwrap_or(s) == format!("shallow {head}").as_bytes()
        }) {
            next = packet(&mut remaining)?;
        }
        if next == PacketLineRef::Flush {
            next = packet(&mut remaining)?;
        }
        ensure!(
            next.as_slice() == Some(b"NAK\n"),
            "unexpected Git upload-pack response"
        );
        pack::check_limits(remaining)?;
        let repo = Repository::init_opts(
            temp.path().join("objects.git"),
            RepositoryInitOptions::new()
                .bare(true)
                .external_template(false),
        )?;
        let odb = repo.odb()?;
        let mut writer = odb.packwriter()?;
        writer.write_all(remaining)?;
        writer.commit()?;
        let commit = repo
            .find_commit(head)
            .context("pack omitted requested Git commit")?;
        let manifests = temp.path().join("manifests");
        std::fs::create_dir(&manifests)?;
        stage_manifests(&repo, commit.tree_id(), &manifests, false)?;
        Ok((temp, manifests))
    })
    .await??;
    let raw =
        crate::discovery::discover_git_manifests(&manifests, exe, digest, url, &head.to_string())
            .await?;
    drop(temp);
    Ok(raw)
}

pub(crate) fn stage_manifests(
    repo: &Repository,
    root: Oid,
    dest: &Path,
    collect_paths: bool,
) -> Result<BTreeMap<String, String>> {
    let mut paths = BTreeMap::new();
    let mut trees = vec![(root, Sha256::new(), Vec::<u8>::new(), 0usize, false)];
    let mut path_bytes = 0usize;
    let mut entries = 0;
    let mut files = 0;
    let mut total = 0;
    while let Some((tree_id, path, prefix, depth, in_node_modules)) = trees.pop() {
        ensure!(depth <= 64, "Git tree depth exceeds acquisition limit");
        let tree = repo.find_tree(tree_id)?;
        entries += tree.len();
        ensure!(entries <= 100_000, "Git tree exceeds acquisition limit");
        let has_shrinkwrap = tree
            .get_name(NPM_SHRINKWRAP)
            .is_some_and(|entry| entry.filemode_raw() == 0o100644);
        for entry in &tree {
            if entry.filemode_raw() == 0o040000 {
                let mut child = path.clone();
                child.update(entry.name_bytes());
                child.update([0]);
                let mut child_prefix = Vec::new();
                if collect_paths {
                    path_bytes =
                        path_bytes.saturating_add(prefix.len() + entry.name_bytes().len() + 1);
                    ensure!(
                        path_bytes <= 32 * 1024 * 1024,
                        "Git paths exceed CI annotation limit"
                    );
                    child_prefix.extend(&prefix);
                    child_prefix.extend(entry.name_bytes());
                    child_prefix.push(b'/');
                }
                trees.push((
                    entry.id(),
                    child,
                    child_prefix,
                    depth + 1,
                    in_node_modules || entry.name_bytes() == b"node_modules",
                ));
                continue;
            }
            let Ok(name) = entry.name() else { continue };
            let adjacent_manifest = |lock: &str| {
                tree.get_name(lock)
                    .is_some_and(|entry| entry.filemode_raw() == 0o100644)
            };
            if entry.filemode_raw() != 0o100644
                || !(matches!(
                    name,
                    "package-lock.json"
                        | NPM_SHRINKWRAP
                        | "yarn.lock"
                        | "pnpm-lock.yaml"
                        | "pom.xml"
                        | "gradle.lockfile"
                        | "uv.lock"
                        | "Cargo.lock"
                        | "composer.lock"
                        | "go.mod"
                        | "go.sum"
                        | "Gemfile.lock"
                        | "poetry.lock"
                        | "Pipfile.lock"
                        | "requirements.txt"
                        | "packages.lock.json"
                ) || (name == "composer.json" && adjacent_manifest("composer.lock"))
                    || (name == "package.json"
                        && !in_node_modules
                        && (has_shrinkwrap || adjacent_manifest("package-lock.json"))))
            {
                continue;
            }
            let staged_name = match name {
                "package-lock.json" | NPM_SHRINKWRAP | "yarn.lock" if in_node_modules => {
                    continue;
                }
                "package-lock.json" if has_shrinkwrap => continue,
                _ => syft_manifest_alias(OsStr::new(name)).unwrap_or(name),
            };
            let (size, kind) = repo.odb()?.read_header(entry.id())?;
            files += 1;
            total += size;
            ensure!(
                kind == ObjectType::Blob
                    && files <= 1024
                    && size <= 4 * 1024 * 1024
                    && total <= 32 * 1024 * 1024,
                "Git manifest exceeds acquisition limits"
            );
            let blob = repo.find_blob(entry.id())?;
            if matches!(
                staged_name,
                "package-lock.json" | "composer.lock" | "Pipfile.lock" | "packages.lock.json"
            ) {
                validate_json_lock(blob.content(), name)?;
            }
            let staged = hex::encode(path.clone().finalize());
            let dir = dest.join(&staged);
            if collect_paths && let Ok(prefix) = std::str::from_utf8(&prefix) {
                path_bytes = path_bytes.saturating_add(prefix.len() + name.len());
                ensure!(
                    path_bytes <= 32 * 1024 * 1024,
                    "Git paths exceed CI annotation limit"
                );
                paths.insert(format!("{staged}/{staged_name}"), format!("{prefix}{name}"));
            }
            std::fs::create_dir_all(&dir)?;
            std::fs::File::create_new(dir.join(staged_name))?.write_all(blob.content())?;
        }
    }
    ensure!(
        files > 0,
        "Git commit contains no supported regular dependency manifests"
    );
    Ok(paths)
}
