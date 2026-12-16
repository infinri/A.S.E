use std::{io::Write, sync::Arc};

use axum::{
    Extension, Json,
    extract::{MatchedPath, Request, State},
    http::{HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::{ApiResult, Shared, current_config};
use crate::operator_gateway::bearer;

#[derive(Clone)]
pub(super) struct Principal(pub(super) String);

#[derive(Clone, serde::Serialize)]
pub(super) struct Session {
    role: &'static str,
    targets: Vec<i64>,
}

pub(super) async fn grants(State(app): State<Shared>) -> ApiResult {
    Ok(Json(
        json!({"project_accounts":app.projects.iter().map(|p| p.grant()).collect::<Vec<_>>(),
        "instance_auditor_enabled":app.auditor_hash.is_some()}),
    ))
}

pub(super) async fn session(Extension(session): Extension<Session>) -> Json<Session> {
    Json(session)
}

pub(super) async fn authorize(
    State(app): State<Shared>,
    mut request: Request,
    next: Next,
) -> Response {
    let Some(token) = bearer(request.headers()) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    let digest = Sha256::digest(token.as_bytes());
    let mut allowed = true;
    let write = !matches!(
        *request.method(),
        axum::http::Method::GET | axum::http::Method::HEAD
    );
    let (principal, session) = if bool::from(app.token_hash.ct_eq(&digest)) {
        (
            "operator".to_owned(),
            Session {
                role: "operator",
                targets: vec![],
            },
        )
    } else if app
        .auditor_hash
        .is_some_and(|hash| bool::from(hash.ct_eq(&digest)))
    {
        allowed = !write;
        (
            "auditor".to_owned(),
            Session {
                role: "auditor",
                targets: vec![],
            },
        )
    } else if let Some(gateway) = app.operator_gateway.as_ref().filter(|g| g.matches(&digest)) {
        let Some(principal) = gateway.principal(request.headers()) else {
            return StatusCode::FORBIDDEN.into_response();
        };
        allowed = !write || gateway.allows_write(request.headers());
        (
            principal,
            Session {
                role: "operator",
                targets: vec![],
            },
        )
    } else if let Some(gateway) = app
        .customer_gateway
        .as_ref()
        .filter(|g| g.identity.matches(&digest))
    {
        let Some(principal) = gateway.identity.principal(request.headers()) else {
            return StatusCode::FORBIDDEN.into_response();
        };
        allowed = !write
            && crate::project_access::allows(request.uri().path(), |target| {
                gateway.targets.binary_search(&target).is_ok()
            });
        (
            principal,
            Session {
                role: "project_auditor",
                targets: gateway.targets.clone(),
            },
        )
    } else if let Some(project) = app.projects.iter().find(|account| account.matches(&digest)) {
        allowed = !write && project.allows(request.uri().path());
        (
            format!("project:{}", project.name),
            Session {
                role: "project_auditor",
                targets: project.target_ids(),
            },
        )
    } else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !write && !allowed {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(_permit) = app.requests.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let store = app.db.advisory();
    // Keep only the registered route template and an allowlisted verb for diagnostics.
    let matched = request.extensions().get::<MatchedPath>().cloned();
    let route = matched
        .as_ref()
        .map(MatchedPath::as_str)
        .unwrap_or("unknown");
    let method = match request.method().as_str() {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "PATCH" => "PATCH",
        "DELETE" => "DELETE",
        _ => "OTHER",
    };
    let intent = if write {
        let ids = route
            .split('/')
            .rev()
            .zip(request.uri().path().split('/').rev())
            .filter_map(|(slot, raw)| {
                let field = slot.strip_prefix('{')?.strip_suffix('}')?;
                let id = raw.parse::<i64>().ok().filter(|id| *id > 0)?;
                Some((field, id))
            })
            .collect::<std::collections::BTreeMap<_, _>>();
        match store
            .audit_intent(&principal, method, route, &json!(ids).to_string())
            .await
        {
            Ok(id) => Some(id),
            Err(_) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "A.S.E. API audit intent failed method={method} route={route} status=503"
                );
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            }
        }
    } else {
        None
    };
    let result = if !allowed {
        StatusCode::FORBIDDEN.into_response()
    } else {
        match current_config(&app).await {
            Ok(config) => {
                request.extensions_mut().insert(session);
                request.extensions_mut().insert(Principal(principal));
                request.extensions_mut().insert(config);
                next.run(request).await
            }
            Err(status) => status.into_response(),
        }
    };
    if result.status().is_server_error() {
        let _ = writeln!(
            std::io::stderr(),
            "A.S.E. API failure method={method} route={route} status={} intent={intent:?}",
            result.status().as_u16()
        );
    }
    if let Some(id) = intent
        && store
            .audit_outcome(id, result.status().as_u16())
            .await
            .is_err()
    {
        let _ = writeln!(
            std::io::stderr(),
            "A.S.E. could not record HTTP outcome for API audit intent {id}"
        );
    }
    result
}

pub(super) fn gateway_browser(app: &Shared, headers: &axum::http::HeaderMap) -> bool {
    let Some(token) = bearer(headers) else {
        return false;
    };
    let digest = Sha256::digest(token.as_bytes());
    app.customer_gateway
        .iter()
        .map(|gateway| &gateway.identity)
        .chain(app.operator_gateway.iter())
        .any(|gateway| gateway.matches(&digest) && gateway.principal(headers).is_some())
}

pub(super) async fn protect_browser(
    State(app): State<Shared>,
    request: Request,
    next: Next,
) -> Response {
    if app.customer_gateway.is_some() && !gateway_browser(&app, request.headers()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(request).await
}

pub(super) async fn browser_headers(
    State(hosts): State<Arc<[String; 2]>>,
    request: Request,
    next: Next,
) -> Response {
    let host = request
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok());
    if !hosts.iter().any(|allowed| Some(allowed.as_str()) == host) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
    );
    response
}
