use std::path::Path;

use anyhow::{Context, Result, ensure};
use axum::http::{HeaderMap, header};
use reqwest::Url;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    issuer: String,
    group: String,
    origin: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CustomerSettings {
    issuer: String,
    group: String,
    origin: String,
    targets: Vec<i64>,
}

pub(crate) struct CustomerGateway {
    pub(crate) identity: OperatorGateway,
    pub(crate) targets: Vec<i64>,
}

pub(crate) struct OperatorGateway {
    settings: Settings,
    pub(crate) digest: [u8; 32],
}

fn single<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
    let mut values = headers.get_all(key).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

pub(crate) fn bearer(headers: &HeaderMap) -> Option<&str> {
    single(headers, header::AUTHORIZATION.as_str())?.strip_prefix("Bearer ")
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value.bytes().all(|b| b.is_ascii_graphic() && b != b',')
}

impl CustomerGateway {
    pub(crate) fn load(path: &Path, reserved: &[[u8; 32]]) -> Result<Self> {
        let mut config: CustomerSettings =
            serde_json::from_slice(&crate::input::read_limited(path, 8192)?)?;
        ensure!(
            !config.targets.is_empty() && config.targets.iter().all(|id| *id > 0),
            "customer browser gateway requires positive project target IDs"
        );
        config.targets.sort_unstable();
        config.targets.dedup();
        let identity = OperatorGateway::from_settings(
            Settings {
                issuer: config.issuer,
                group: config.group,
                origin: config.origin,
            },
            "ASE_CUSTOMER_GATEWAY_TOKEN",
            reserved,
        )?;
        Ok(Self {
            identity,
            targets: config.targets,
        })
    }
}

impl OperatorGateway {
    pub(crate) fn load(path: &Path, reserved: &[[u8; 32]]) -> Result<Self> {
        let settings: Settings = serde_json::from_slice(&crate::input::read_limited(path, 8192)?)?;
        Self::from_settings(settings, "ASE_OPERATOR_GATEWAY_TOKEN", reserved)
    }

    fn from_settings(settings: Settings, token_env: &str, reserved: &[[u8; 32]]) -> Result<Self> {
        let issuer = Url::parse(&settings.issuer)?;
        ensure!(
            (issuer.scheme() == "https"
                || (issuer.scheme() == "http" && issuer.host_str() == Some("127.0.0.1")))
                && issuer.host_str().is_some()
                && issuer.username().is_empty()
                && issuer.password().is_none()
                && issuer.fragment().is_none()
                && issuer.query().is_none(),
            "invalid browser gateway issuer"
        );
        let origin = Url::parse(&settings.origin)?;
        ensure!(
            origin.scheme() == "https" && origin.origin().ascii_serialization() == settings.origin,
            "browser gateway requires an exact HTTPS origin without a path"
        );
        ensure!(
            valid_identifier(&settings.group),
            "browser gateway group requires one printable group identifier"
        );
        let token =
            std::env::var(token_env).with_context(|| format!("{token_env} is unavailable"))?;
        ensure!(
            crate::input::is_api_token(&token),
            "browser gateway token requires 32 to 1024 visible ASCII characters"
        );
        let digest = Sha256::digest(token.as_bytes()).into();
        ensure!(
            !reserved.contains(&digest),
            "API credentials must use distinct tokens"
        );
        Ok(Self { settings, digest })
    }

    pub(crate) fn matches(&self, digest: &[u8]) -> bool {
        self.digest.ct_eq(digest).into()
    }

    pub(crate) fn principal(&self, headers: &HeaderMap) -> Option<String> {
        if single(headers, "x-ase-oidc-group")? != self.settings.group
            || single(headers, "x-ase-oidc-issuer")? != self.settings.issuer
        {
            return None;
        }
        let subject = single(headers, "x-ase-oidc-subject")?;
        if !valid_identifier(subject) {
            return None;
        }
        Some(format!("oidc:{}#{subject}", self.settings.issuer))
    }

    pub(crate) fn allows_write(&self, headers: &HeaderMap) -> bool {
        single(headers, "origin") == Some(self.settings.origin.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operator_session_requires_single_bound_identity_and_origin_headers() {
        let gateway = OperatorGateway {
            settings: Settings {
                issuer: "https://id.example/test".into(),
                group: "admins".into(),
                origin: "https://console.example".into(),
            },
            digest: [0; 32],
        };
        let mut headers = HeaderMap::new();
        headers.insert("x-ase-oidc-group", "admins".parse().unwrap());
        headers.insert(
            "x-ase-oidc-issuer",
            "https://id.example/test".parse().unwrap(),
        );
        assert!(gateway.principal(&headers).is_none());
        headers.insert("x-ase-oidc-subject", "subject-1".parse().unwrap());
        assert_eq!(
            gateway.principal(&headers).as_deref(),
            Some("oidc:https://id.example/test#subject-1")
        );
        headers.append("x-ase-oidc-subject", "second".parse().unwrap());
        assert!(gateway.principal(&headers).is_none());
        headers.insert("origin", "https://console.example".parse().unwrap());
        assert!(gateway.allows_write(&headers));
        headers.append("origin", "https://console.example".parse().unwrap());
        assert!(!gateway.allows_write(&headers));
    }
}
