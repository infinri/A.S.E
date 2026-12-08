use std::path::Path;

use anyhow::{Context, Result, ensure};
use axum::http::HeaderMap;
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

pub(crate) struct OperatorGateway {
    settings: Settings,
    pub(crate) digest: [u8; 32],
}

fn single<'a>(headers: &'a HeaderMap, key: &str) -> Option<&'a str> {
    let mut values = headers.get_all(key).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

impl OperatorGateway {
    pub(crate) fn load(path: &Path, reserved: &[[u8; 32]]) -> Result<Self> {
        let settings: Settings = serde_json::from_slice(&crate::input::read_limited(path, 8192)?)?;
        let issuer = Url::parse(&settings.issuer)?;
        ensure!(
            (issuer.scheme() == "https"
                || (issuer.scheme() == "http" && issuer.host_str() == Some("127.0.0.1")))
                && issuer.host_str().is_some()
                && issuer.username().is_empty()
                && issuer.password().is_none()
                && issuer.fragment().is_none()
                && issuer.query().is_none(),
            "invalid operator gateway issuer"
        );
        let origin = Url::parse(&settings.origin)?;
        ensure!(
            origin.scheme() == "https" && origin.origin().ascii_serialization() == settings.origin,
            "operator gateway requires an exact HTTPS origin without a path"
        );
        ensure!(
            !settings.group.is_empty()
                && settings.group.len() <= 255
                && settings
                    .group
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && b != b','),
            "operator gateway group requires one printable group identifier"
        );
        let token = std::env::var("ASE_OPERATOR_GATEWAY_TOKEN")
            .context("operator gateway token unavailable")?;
        ensure!(
            (32..=1024).contains(&token.len()) && token.bytes().all(|b| b.is_ascii_graphic()),
            "operator gateway token requires 32 to 1024 visible ASCII characters"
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
        if subject.is_empty()
            || subject.len() > 255
            || !subject.bytes().all(|b| b.is_ascii_graphic() && b != b',')
        {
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
