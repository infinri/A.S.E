use std::{io::Write, sync::Arc};

use axum::{
    Extension, Json,
    extract::{MatchedPath, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use super::{ApiResult, RequestConfig, Shared, current_config};
use crate::operator_gateway::bearer;

#[derive(Clone)]
pub(super) struct Principal(pub(super) String);

#[derive(Clone, serde::Serialize)]
pub(super) struct Session {
    role: &'static str,
    targets: Vec<i64>,
}

impl Session {
    pub(super) fn target_scope(&self) -> Option<&[i64]> {
        (self.role == "project_auditor").then_some(&self.targets)
    }
}

pub(super) async fn grants(
    State(app): State<Shared>,
    Extension(current): Extension<RequestConfig>,
) -> ApiResult {
    let mut projects = app
        .projects
        .iter()
        .map(|project| project.grant())
        .collect::<Vec<_>>();
    projects.extend(
        current
            .config
            .project_api
            .grants(current.managed_profile_protected),
    );
    Ok(Json(json!({"project_accounts":projects,
        "instance_auditor_enabled":app.auditor_hash.is_some()})))
}

#[derive(serde::Serialize)]
pub(super) struct SessionResponse {
    #[serde(flatten)]
    session: Session,
    #[serde(flatten)]
    browser: Option<super::auth::BrowserSession>,
}

pub(super) async fn session(
    Extension(session): Extension<Session>,
    browser: Option<Extension<super::auth::BrowserSession>>,
) -> Json<SessionResponse> {
    Json(SessionResponse {
        session,
        browser: browser.map(|Extension(session)| session),
    })
}

pub(super) async fn authorize(
    State(app): State<Shared>,
    mut request: Request,
    next: Next,
) -> Response {
    let mut allowed = true;
    let mut managed_request = None;
    let write = !matches!(
        *request.method(),
        axum::http::Method::GET | axum::http::Method::HEAD
    );
    let self_account = matches!(request.uri().path(), "/auth/logout" | "/auth/password");
    let (principal, session) = if request.headers().contains_key(header::AUTHORIZATION) {
        if self_account {
            return StatusCode::FORBIDDEN.into_response();
        }
        let Some(token) = bearer(request.headers()) else {
            return StatusCode::UNAUTHORIZED.into_response();
        };
        let digest = Sha256::digest(token.as_bytes());
        if app
            .token_hash
            .is_some_and(|hash| bool::from(hash.ct_eq(&digest)))
        {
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
                && crate::project_access::Credential::path_allowed(
                    request.uri().path(),
                    |target| gateway.targets.binary_search(&target).is_ok(),
                );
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
        } else if crate::project_access::is_managed_token(token) && app.profile.is_some() {
            let Ok(permit) = app.requests.try_acquire() else {
                return StatusCode::TOO_MANY_REQUESTS.into_response();
            };
            let Ok(config) = current_config(&app).await else {
                return StatusCode::UNAUTHORIZED.into_response();
            };
            if !config.managed_profile_protected {
                return StatusCode::UNAUTHORIZED.into_response();
            }
            let Some(project) = config.config.project_api.find(&digest) else {
                return StatusCode::UNAUTHORIZED.into_response();
            };
            allowed = !write && project.allows(request.uri().path());
            managed_request = Some((permit, config));
            (
                format!("project:managed:{}", project.name),
                Session {
                    role: "project_auditor",
                    targets: project.target_ids(),
                },
            )
        } else {
            return StatusCode::UNAUTHORIZED.into_response();
        }
    } else if let Some(auth) = &app.browser_auth {
        let Ok(permit) = app.requests.try_acquire() else {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        };
        let (identity, key) = match auth.authenticate(request.headers()).await {
            Ok(Some(session)) => session,
            Ok(None) => return StatusCode::UNAUTHORIZED.into_response(),
            Err(status) => return status.into_response(),
        };
        if !auth.request_allowed(&identity, request.headers(), write) {
            return StatusCode::FORBIDDEN.into_response();
        }
        if self_account {
            // Credential revocation must still work while the monitoring database is unavailable.
            request.extensions_mut().insert(identity.session);
            request.extensions_mut().insert(key);
            return next.run(request).await;
        }
        let role = identity.role;
        allowed = match role {
            "operator" => true,
            "auditor" => !write,
            _ => {
                !write
                    && crate::project_access::Credential::path_allowed(
                        request.uri().path(),
                        |target| identity.targets.contains(&target),
                    )
            }
        };
        let config = match current_config(&app).await {
            Ok(config) => config,
            Err(status) => return status.into_response(),
        };
        if identity.session.auth_method == "trusted_local"
            && super::auth::has_managed_project_accounts(&config.config)
        {
            return StatusCode::FORBIDDEN.into_response();
        }
        managed_request = Some((permit, config));
        let principal = format!("user:{}", identity.session.username);
        request.extensions_mut().insert(identity.session);
        request.extensions_mut().insert(key);
        (
            principal,
            Session {
                role,
                targets: identity.targets,
            },
        )
    } else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if !write && !allowed {
        return StatusCode::FORBIDDEN.into_response();
    }
    let (_permit, managed_config) = if let Some((permit, config)) = managed_request {
        (permit, Some(config))
    } else {
        let Ok(permit) = app.requests.try_acquire() else {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        };
        (permit, None)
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
        let config = if let Some(config) = managed_config {
            Ok(config)
        } else {
            current_config(&app).await
        };
        match config {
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

pub(super) async fn view_request(
    State(app): State<Shared>,
    request: Request,
    next: Next,
) -> Response {
    if !matches!(
        *request.method(),
        axum::http::Method::GET | axum::http::Method::HEAD
    ) {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    if !app.public_dashboard {
        return authorize(State(app), request, next).await;
    }
    let Ok(_permit) = app.requests.try_acquire() else {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    };
    let config = match current_config(&app).await {
        Ok(config) => config,
        Err(status) => return status.into_response(),
    };
    if super::auth::has_managed_project_accounts(&config.config) {
        return StatusCode::UNAUTHORIZED.into_response();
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
    let is_brand_asset = matches!(*request.method(), Method::GET | Method::HEAD)
        && matches!(
            request.uri().path(),
            "/infinri-logo-champagne.webp"
                | "/fonts/cinzel-variable.woff2"
                | "/fonts/sourcesans3-variable.woff2"
                | "/fonts/jetbrainsmono-variable.woff2"
        );
    let mut response = next.run(request).await;
    let cache_control = if is_brand_asset && response.status().is_success() {
        "public, max-age=86400"
    } else {
        "no-store"
    };
    let headers = response.headers_mut();
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
    );
    response
}
