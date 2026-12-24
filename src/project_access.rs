use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const MANAGED_PREFIX: &str = "ase-project-";

pub(crate) fn is_managed_token(token: &str) -> bool {
    token
        .strip_prefix(MANAGED_PREFIX)
        .is_some_and(|body| body.len() == 64 && body.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

pub(crate) fn parse_digest(value: &str) -> Option<[u8; 32]> {
    let mut digest = [0; 32];
    hex::decode_to_slice(value, &mut digest).ok()?;
    Some(digest)
}

pub(crate) fn check_managed_profile(path: &Path) -> Result<()> {
    let file = path.symlink_metadata()?;
    ensure!(
        file.file_type().is_file(),
        "managed credentials require a regular profile"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let absolute = std::path::absolute(path)?;
        let directory = absolute
            .parent()
            .context("missing profile directory")?
            .metadata()?;
        ensure!(
            file.permissions().mode() & 0o022 == 0 && directory.permissions().mode() & 0o022 == 0,
            "managed credentials require an owner-writable profile and directory"
        );
    }
    Ok(())
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct ManagedAccounts {
    pub enabled: bool,
    pub accounts: BTreeMap<String, ManagedAccount>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ManagedAccount {
    #[serde(deserialize_with = "deserialize_digest")]
    pub sha256: [u8; 32],
    pub targets: BTreeSet<i64>,
}

fn deserialize_digest<'de, D: serde::Deserializer<'de>>(input: D) -> Result<[u8; 32], D::Error> {
    parse_digest(&String::deserialize(input)?)
        .ok_or_else(|| serde::de::Error::custom("project credential requires a SHA-256 digest"))
}

pub(crate) fn valid_name(name: &str) -> bool {
    !name.trim().is_empty() && name.len() <= 128 && !name.chars().any(char::is_control)
}

impl ManagedAccounts {
    pub(crate) fn validate(&self) -> Result<()> {
        let mut digests = BTreeSet::new();
        for (name, account) in &self.accounts {
            ensure!(valid_name(name), "invalid managed project credential name");
            ensure!(
                !account.targets.is_empty() && account.targets.iter().all(|id| *id > 0),
                "project credentials require positive target IDs"
            );
            ensure!(
                digests.insert(account.sha256),
                "API credentials must use distinct tokens"
            );
        }
        Ok(())
    }

    pub(crate) fn find(&self, digest: &[u8]) -> Option<Credential> {
        if !self.enabled {
            return None;
        }
        let (name, account) = self
            .accounts
            .iter()
            .find(|(_, account)| bool::from(account.sha256.ct_eq(digest)))?;
        Some(Credential {
            name: name.clone(),
            teams: BTreeSet::new(),
            digest: account.sha256,
            targets: account.targets.clone(),
        })
    }

    pub(crate) fn grants(&self, protected: bool) -> Vec<serde_json::Value> {
        self.accounts
            .iter()
            .map(|(name, account)| {
                serde_json::json!({"name":name,"role":"project_auditor","targets":account.targets,
                    "managed":true,"active":self.enabled && protected})
            })
            .collect()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Account {
    name: String,
    token_env: String,
    #[serde(default)]
    targets: BTreeSet<i64>,
    #[serde(default)]
    teams: BTreeSet<String>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Definitions {
    Accounts(Vec<Account>),
    Directory(Directory),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Directory {
    teams: BTreeMap<String, BTreeSet<i64>>,
    accounts: Vec<Account>,
}

impl Definitions {
    fn resolve(self) -> Result<Vec<Account>> {
        let (teams, mut accounts) = match self {
            Self::Accounts(accounts) => (BTreeMap::new(), accounts),
            Self::Directory(directory) => (directory.teams, directory.accounts),
        };
        for (name, targets) in &teams {
            ensure!(
                !name.trim().is_empty() && targets.iter().all(|id| *id > 0),
                "team grants require a name and positive target IDs"
            );
        }
        for account in &mut accounts {
            for team in &account.teams {
                account.targets.extend(
                    teams
                        .get(team)
                        .context("account refers to an undefined team")?,
                );
            }
        }
        Ok(accounts)
    }
}

pub struct Credential {
    pub name: String,
    teams: BTreeSet<String>,
    digest: [u8; 32],
    targets: BTreeSet<i64>,
}

impl Credential {
    pub fn load(path: &Path, reserved: &[[u8; 32]]) -> Result<Vec<Self>> {
        let definitions: Definitions =
            serde_json::from_slice(&crate::input::read_limited(path, 64 * 1024)?)?;
        let mut unique = reserved.iter().copied().collect::<BTreeSet<_>>();
        let mut names = BTreeSet::new();
        let mut credentials = Vec::new();
        for account in definitions.resolve()? {
            ensure!(
                valid_name(&account.name) && names.insert(account.name.clone()),
                "project credential names must be unique, printable and 1 to 128 bytes"
            );
            ensure!(
                !account.targets.is_empty() && account.targets.iter().all(|id| *id > 0),
                "project credentials require positive target IDs"
            );
            ensure!(
                !account.token_env.is_empty()
                    && account
                        .token_env
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "invalid project token environment variable name"
            );
            let token =
                std::env::var(account.token_env).context("project API token is unavailable")?;
            ensure!(
                crate::input::is_api_token(&token),
                "project API tokens require 32 to 1024 visible ASCII characters"
            );
            let digest = Sha256::digest(token.as_bytes()).into();
            ensure!(
                unique.insert(digest),
                "API credentials must use distinct tokens"
            );
            credentials.push(Self {
                name: account.name,
                teams: account.teams,
                digest,
                targets: account.targets,
            });
        }
        Ok(credentials)
    }

    pub fn grant(&self) -> serde_json::Value {
        serde_json::json!({"name":self.name,"role":"project_auditor","teams":self.teams,"targets":self.targets})
    }

    pub fn matches(&self, digest: &[u8]) -> bool {
        self.digest.ct_eq(digest).into()
    }

    pub fn target_ids(&self) -> Vec<i64> {
        self.targets.iter().copied().collect()
    }

    pub fn allows(&self, path: &str) -> bool {
        Self::path_allowed(path, |id| self.targets.contains(&id))
    }

    pub(crate) fn path_allowed(path: &str, has_target: impl FnOnce(i64) -> bool) -> bool {
        if matches!(
            path,
            "/session"
                | "/portfolio/overview"
                | "/portfolio/projects"
                | "/portfolio/technologies"
                | "/portfolio/technologies/detail"
                | "/portfolio/vulnerabilities"
                | "/portfolio/vulnerabilities/detail"
                | "/portfolio/evidence"
                | "/portfolio/remediation"
                | "/portfolio/activity"
        ) {
            return true;
        }
        if let Some((kind, id)) = path
            .strip_prefix("/portfolio/evidence/")
            .and_then(|tail| tail.split_once('/'))
        {
            return matches!(kind, "inventory" | "evaluation")
                && id
                    .parse::<i64>()
                    .is_ok_and(|record| record > 0 && record.to_string() == id);
        }
        if let Some(event) = path.strip_prefix("/portfolio/activity/detail/") {
            return event.split_once('-').is_some_and(|(kind, id)| {
                matches!(kind, "inventory" | "evaluation" | "occurrence")
                    && id
                        .parse::<i64>()
                        .is_ok_and(|record| record > 0 && record.to_string() == id)
            });
        }
        let Some((target, resource)) = path
            .strip_prefix("/targets/")
            .and_then(|p| p.split_once('/'))
        else {
            return false;
        };
        matches!(
            resource,
            "inventory"
                | "graph"
                | "lifecycle"
                | "grype-triage"
                | "evaluation-evidence"
                | "risk-history"
                | "java-reachability"
                | "function-reachability"
                | "correlation"
                | "remediation-plan"
        ) && target
            .parse::<i64>()
            .is_ok_and(|id| id.to_string() == target && has_target(id))
    }
}
