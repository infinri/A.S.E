use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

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
                !account.name.trim().is_empty()
                    && account.name.len() <= 128
                    && !account.name.chars().any(char::is_control)
                    && names.insert(account.name.clone()),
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
        allows(path, |target| self.targets.contains(&target))
    }
}

pub(crate) fn allows(path: &str, granted: impl FnOnce(i64) -> bool) -> bool {
    if path == "/session" {
        return true;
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
            | "risk-history"
            | "evaluation-evidence"
            | "java-reachability"
            | "function-reachability"
            | "correlation"
            | "remediation-plan"
    ) && target
        .parse::<i64>()
        .is_ok_and(|id| id.to_string() == target && granted(id))
}
