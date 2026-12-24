use axum::{Extension, Json};
use serde_json::{Value, json};

use super::RequestConfig;
use crate::provider_setup::LocalProvider;

pub(super) async fn integrations(Extension(current): Extension<RequestConfig>) -> Json<Value> {
    let config = &current.config;
    let database = if config.postgres().is_some() {
        "postgresql"
    } else if let Some((driver, _)) = config.mysql() {
        driver
    } else {
        "sqlite"
    };
    let destinations = config
        .notifications
        .iter()
        .map(|(name, settings)| {
            json!({
                "name": name,
                "provider": settings.provider_name(),
                "dashboard_links": settings.dashboard_links_enabled(),
                "finding_details": settings.finding_details_enabled(),
            })
        })
        .collect::<Vec<_>>();
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "database": database,
        "profile_revision": current.revision,
        "trusted_local_providers": config.worker.trusted_local_providers,
        "risk_activations": config.business_risk.len(),
        "remediation_sla": config.remediation_sla.as_ref().map(|sla| json!({
            "version": sla.version,
            "default_days": sla.default_days,
            "owner_overrides": sla.owner_days.len(),
        })),
        "destinations": destinations,
        "local_providers": {
            "syft": config.providers.configured_executable(LocalProvider::Syft).is_some(),
            "grype": config.providers.configured_executable(LocalProvider::Grype).is_some(),
            "cve-binary-tool": config.providers.binary_signature_launcher().is_some(),
        },
        "project_credentials": {
            "enabled": current.managed_profile_protected,
            "accounts": config.project_api.grants(current.managed_profile_protected),
        },
    }))
}
