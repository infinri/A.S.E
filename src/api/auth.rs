use std::{num::NonZeroU32, path::Path, sync::Arc, time::Duration};

use anyhow::{Context, Result, ensure};
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, State, rejection::JsonRejection},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    routing::{get, post},
};
use ring::{
    pbkdf2,
    rand::{SecureRandom, SystemRandom},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

use super::{Shared, current_config};

const COOKIE: &str = "__Host-ase-session";
const COOKIE_FLAGS: &str = "Path=/; Secure; HttpOnly; SameSite=Strict";
const SESSION_TTL: i64 = 12 * 60 * 60;
const REMEMBER_TTL: i64 = 30 * 24 * 60 * 60;
const LOCAL_TTL: i64 = 2 * 60;
const RECOVERY_TTL: i64 = 15 * 60;
const ACCOUNT_ATTEMPT_WINDOW: i64 = 5 * 60;
const ACCOUNT_ATTEMPT_LIMIT: i64 = 10;
const GLOBAL_LOGIN_WINDOW: i64 = 60;
const GLOBAL_LOGIN_LIMIT: i64 = 120;
const ITERATIONS: NonZeroU32 = NonZeroU32::new(600_000).unwrap();

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS browser_accounts (
    username TEXT PRIMARY KEY,
    email TEXT UNIQUE,
    salt BLOB NOT NULL,
    verifier BLOB NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('operator','auditor','project_auditor')),
    targets TEXT NOT NULL,
    revision INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS browser_sessions (
    digest BLOB PRIMARY KEY,
    username TEXT NOT NULL REFERENCES browser_accounts(username) ON DELETE CASCADE,
    csrf TEXT NOT NULL,
    expires INTEGER NOT NULL,
    local INTEGER NOT NULL CHECK(local IN (0,1))
);
CREATE INDEX IF NOT EXISTS browser_sessions_expires ON browser_sessions(expires);
CREATE INDEX IF NOT EXISTS browser_sessions_username ON browser_sessions(username);
CREATE TABLE IF NOT EXISTS browser_password_recovery (
    username TEXT PRIMARY KEY REFERENCES browser_accounts(username) ON DELETE CASCADE,
    digest BLOB NOT NULL UNIQUE,
    expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS browser_attempts (
    bucket TEXT PRIMARY KEY,
    started INTEGER NOT NULL,
    attempts INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS browser_local_activation (
    id INTEGER PRIMARY KEY CHECK(id=1),
    digest BLOB NOT NULL,
    expires INTEGER NOT NULL,
    port INTEGER NOT NULL CHECK(port BETWEEN 1 AND 65535)
);";

type HttpResult<T> = std::result::Result<T, StatusCode>;

pub(super) struct BrowserAuth {
    pool: SqlitePool,
    password_work: Arc<Semaphore>,
    origins: Vec<String>,
    recovery_email: Option<Arc<crate::notify::EmailRelay>>,
    trusted_local: bool,
    port: u16,
}

#[derive(Clone, Serialize)]
pub(super) struct BrowserSession {
    pub(super) username: String,
    pub(super) auth_method: &'static str,
    csrf_token: String,
}

pub(super) struct BrowserIdentity {
    pub(super) session: BrowserSession,
    pub(super) role: &'static str,
    pub(super) targets: Vec<i64>,
}

#[derive(Clone)]
pub(super) struct SessionKey([u8; 32]);

#[derive(sqlx::FromRow)]
struct StoredAccount {
    username: String,
    salt: Vec<u8>,
    verifier: Vec<u8>,
    revision: i64,
}

#[derive(sqlx::FromRow)]
struct StoredSession {
    username: String,
    csrf: String,
    role: String,
    targets: String,
    local: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Login {
    username: String,
    password: String,
    #[serde(default)]
    remember_me: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordChange {
    current_password: String,
    new_password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordRecovery {
    code: String,
    new_password: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryRequest {
    login: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalActivation {
    proof: String,
}

#[derive(Serialize)]
struct AuthStatus {
    enabled: bool,
    setup_required: bool,
    trusted_local_enabled: bool,
    sso_enabled: bool,
    public_dashboard: bool,
    email_recovery_enabled: bool,
}

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

fn random_bytes() -> Result<[u8; 32]> {
    let mut bytes = [0; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| anyhow::anyhow!("secure random source is unavailable"))?;
    Ok(bytes)
}

fn proof_bytes(proof: &str) -> Option<[u8; 32]> {
    if proof.len() != 64 {
        return None;
    }
    let mut bytes = [0; 32];
    hex::decode_to_slice(proof, &mut bytes).ok()?;
    Some(bytes)
}

fn proof_digest(proof: &str) -> Option<[u8; 32]> {
    Some(Sha256::digest(proof_bytes(proof)?).into())
}

fn verifier(password: &str, salt: &[u8]) -> [u8; 32] {
    let mut hash = [0; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        ITERATIONS,
        salt,
        password.as_bytes(),
        &mut hash,
    );
    hash
}

fn valid_password(password: &str) -> bool {
    (15..=1024).contains(&password.len()) && password.chars().take(15).count() == 15
}

fn valid_username(username: &str) -> bool {
    (1..=64).contains(&username.len())
        && username
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

fn valid_email(email: &str) -> bool {
    let Some((name, host)) = email.split_once('@') else {
        return false;
    };
    email.len() <= 254
        && !name.is_empty()
        && !host.is_empty()
        && !host.contains('@')
        && email.bytes().all(|byte| byte.is_ascii_graphic())
}

fn session_role(value: &str) -> Option<&'static str> {
    match value {
        "operator" => Some("operator"),
        "auditor" => Some("auditor"),
        "project_auditor" => Some("project_auditor"),
        _ => None,
    }
}

fn setup_file(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .context("browser authentication database needs a parent directory")?;
    ensure!(
        parent.is_dir(),
        "browser authentication database directory does not exist"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            std::fs::metadata(parent)?.permissions().mode() & 0o022 == 0,
            "browser authentication database directory must not be writable by group or others"
        );
    }
    match crate::store::private_open_options()
        .create_new(true)
        .open(path)
    {
        Ok(_) => (),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error.into()),
    }
    let metadata = path.symlink_metadata()?;
    ensure!(
        metadata.is_file(),
        "browser authentication database must be a regular file"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o077 == 0,
            "browser authentication database requires owner-only permissions"
        );
    }
    Ok(())
}

fn resolved_path(path: &Path) -> Result<std::path::PathBuf> {
    let absolute = std::path::absolute(path)?;
    match absolute.canonicalize() {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let Some(parent) = absolute.parent() else {
                return Ok(absolute);
            };
            let Some(name) = absolute.file_name() else {
                return Ok(absolute);
            };
            Ok(parent
                .canonicalize()
                .map_or(absolute.clone(), |parent| parent.join(name)))
        }
        Err(error) => Err(error.into()),
    }
}

fn same_file(first: &Path, second: &Path) -> Result<bool> {
    let first = resolved_path(first)?;
    let second = resolved_path(second)?;
    if first == second {
        return Ok(true);
    }
    #[cfg(windows)]
    if first.to_string_lossy().to_lowercase() == second.to_string_lossy().to_lowercase() {
        return Ok(true);
    }
    #[cfg(unix)]
    if let (Ok(first), Ok(second)) = (first.metadata(), second.metadata()) {
        use std::os::unix::fs::MetadataExt;
        return Ok(first.dev() == second.dev() && first.ino() == second.ino());
    }
    Ok(false)
}

async fn open(path: &Path) -> Result<SqlitePool> {
    let path = std::path::absolute(path)?;
    setup_file(&path)?;
    let pool = SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(path)
                .busy_timeout(Duration::from_secs(5))
                .foreign_keys(true),
        )
        .await?;
    let mut transaction = pool.begin_with("BEGIN IMMEDIATE").await?;
    let application_id: i64 = sqlx::query_scalar("PRAGMA application_id")
        .fetch_one(&mut *transaction)
        .await?;
    const BROWSER_DATABASE_ID: i64 = 0x41534541;
    if application_id == 0 {
        let occupied: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM sqlite_schema)")
            .fetch_one(&mut *transaction)
            .await?;
        ensure!(
            !occupied,
            "browser authentication requires a separate database file"
        );
        sqlx::query("PRAGMA application_id = 0x41534541")
            .execute(&mut *transaction)
            .await?;
    } else {
        ensure!(
            application_id == BROWSER_DATABASE_ID,
            "browser authentication requires a separate database file"
        );
    }
    sqlx::raw_sql(SCHEMA).execute(&mut *transaction).await?;
    transaction.commit().await?;
    Ok(pool)
}

pub(super) async fn user_add(
    path: &Path,
    username: &str,
    email: Option<&str>,
    password: &str,
    role: &str,
    targets: &[i64],
    initial: bool,
) -> Result<()> {
    ensure!(
        valid_username(username),
        "use a username of 1 to 64 letters, digits, periods, underscores, or hyphens"
    );
    ensure!(email.is_none_or(valid_email), "invalid email address");
    ensure!(
        valid_password(password),
        "use a password of at least 15 characters and at most 1024 bytes"
    );
    ensure!(session_role(role).is_some(), "invalid browser account role");
    ensure!(
        (role == "project_auditor") == !targets.is_empty()
            && targets.len() <= 128
            && targets.iter().all(|target| *target > 0),
        "only project auditors require project IDs, up to 128"
    );
    ensure!(
        !initial || role == "operator",
        "initial administrator must be an operator"
    );
    let targets = targets
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    let pool = open(path).await?;
    let salt = random_bytes()?;
    let password = password.to_owned();
    let hash = tokio::task::spawn_blocking(move || verifier(&password, &salt)).await?;
    let mut transaction = pool.begin_with("BEGIN IMMEDIATE").await?;
    let occupied: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM browser_accounts)")
        .fetch_one(&mut *transaction)
        .await?;
    ensure!(
        if initial { !occupied } else { occupied },
        "run initial administrator setup once before adding accounts"
    );
    let saved = sqlx::query(
        "INSERT INTO browser_accounts (username,email,salt,verifier,role,targets) VALUES (?,?,?,?,?,?)",
    )
    .bind(username.to_ascii_lowercase())
    .bind(email.map(str::to_ascii_lowercase))
    .bind(salt.as_slice())
    .bind(hash.as_slice())
    .bind(role)
    .bind(serde_json::to_string(&targets)?)
    .execute(&mut *transaction)
    .await;
    if let Err(sqlx::Error::Database(error)) = &saved {
        ensure!(
            !error.is_unique_violation(),
            "username or email already exists"
        );
    }
    saved?;
    transaction.commit().await?;
    Ok(())
}

pub(super) async fn password_reset(path: &Path, username: &str, password: &str) -> Result<()> {
    ensure!(valid_username(username), "invalid username");
    ensure!(
        valid_password(password),
        "use a password of at least 15 characters and at most 1024 bytes"
    );
    let pool = open(path).await?;
    let salt = random_bytes()?;
    let password = password.to_owned();
    let hash = tokio::task::spawn_blocking(move || verifier(&password, &salt)).await?;
    ensure!(
        replace_password(
            &pool,
            &username.to_ascii_lowercase(),
            None,
            &salt,
            &hash,
            None
        )
        .await?,
        "browser account does not exist"
    );
    Ok(())
}

pub(super) async fn recovery_code(path: &Path, username: &str) -> Result<String> {
    ensure!(valid_username(username), "invalid username");
    let pool = open(path).await?;
    issue_recovery_code(&pool, &username.to_ascii_lowercase(), true)
        .await?
        .context("browser account does not exist")
}

async fn issue_recovery_code(
    pool: &SqlitePool,
    username: &str,
    replace_active: bool,
) -> Result<Option<String>> {
    let code = random_bytes()?;
    let digest = Sha256::digest(code);
    let timestamp = now();
    let issued = sqlx::query(
        "INSERT INTO browser_password_recovery (username,digest,expires)
         SELECT username,?,? FROM browser_accounts WHERE username=?
         ON CONFLICT(username) DO UPDATE SET digest=excluded.digest, expires=excluded.expires
         WHERE ? OR browser_password_recovery.expires<=?",
    )
    .bind(digest.as_slice())
    .bind(timestamp + RECOVERY_TTL)
    .bind(username)
    .bind(replace_active)
    .bind(timestamp)
    .execute(pool)
    .await?
    .rows_affected();
    Ok((issued == 1).then(|| hex::encode(code)))
}

async fn replace_password(
    pool: &SqlitePool,
    username: &str,
    revision: Option<i64>,
    salt: &[u8],
    hash: &[u8],
    recovery: Option<&[u8]>,
) -> Result<bool> {
    let mut transaction = pool.begin().await?;
    let changed = sqlx::query(
        "UPDATE browser_accounts SET verifier=?, salt=?, revision=revision+1
         WHERE username=? AND (? IS NULL OR revision=?)
           AND (? IS NULL OR EXISTS(
             SELECT 1 FROM browser_password_recovery
             WHERE username=browser_accounts.username AND digest=? AND expires>?
           ))",
    )
    .bind(hash)
    .bind(salt)
    .bind(username)
    .bind(revision)
    .bind(revision)
    .bind(recovery)
    .bind(recovery)
    .bind(now())
    .execute(&mut *transaction)
    .await?
    .rows_affected();
    if changed == 0 {
        return Ok(false);
    }
    sqlx::query("DELETE FROM browser_password_recovery WHERE username=?")
        .bind(username)
        .execute(&mut *transaction)
        .await?;
    sqlx::query("DELETE FROM browser_sessions WHERE username=?")
        .bind(username)
        .execute(&mut *transaction)
        .await?;
    sqlx::query("DELETE FROM browser_attempts WHERE bucket IN (?, ?)")
        .bind(format!("login:{username}"))
        .bind(format!("password:{username}"))
        .execute(&mut *transaction)
        .await?;
    sqlx::query("DELETE FROM browser_local_activation")
        .execute(&mut *transaction)
        .await?;
    transaction.commit().await?;
    Ok(true)
}

pub(super) async fn local_activation(path: &Path, port: u16) -> Result<String> {
    ensure!(
        port != 0,
        "trusted local activation requires the running dashboard port"
    );
    let pool = open(path).await?;
    let proof = random_bytes()?;
    let digest = Sha256::digest(proof);
    let issued = sqlx::query(
        "INSERT INTO browser_local_activation (id,digest,expires,port)
         SELECT 1, ?, ?, ? WHERE (SELECT COUNT(*) FROM browser_accounts)=1
         AND EXISTS(SELECT 1 FROM browser_accounts WHERE role='operator')
         ON CONFLICT(id) DO UPDATE SET digest=excluded.digest, expires=excluded.expires, port=excluded.port",
    )
    .bind(digest.as_slice())
    .bind(now() + LOCAL_TTL)
    .bind(port)
    .execute(&pool)
    .await?
    .rows_affected();
    ensure!(
        issued == 1,
        "trusted local activation requires exactly one operator account"
    );
    Ok(hex::encode(proof))
}

fn exact_https_origin(raw: &str) -> Result<String> {
    let url = reqwest::Url::parse(raw).context("invalid configured browser origin")?;
    ensure!(
        url.scheme() == "https"
            && url.origin().ascii_serialization() == raw
            && url.username().is_empty()
            && url.password().is_none(),
        "ASE_BROWSER_ORIGIN requires an exact HTTPS origin without a trailing slash"
    );
    Ok(raw.to_owned())
}

impl BrowserAuth {
    pub(super) async fn from_environment(
        address: std::net::SocketAddr,
        multi_user: bool,
        monitoring_path: Option<&Path>,
        config: &crate::Config,
    ) -> Result<Option<Self>> {
        let trusted_local = match std::env::var("ASE_TRUSTED_LOCAL") {
            Ok(value) if value == "1" => true,
            Ok(value) if value == "0" => false,
            Err(std::env::VarError::NotPresent) => false,
            _ => anyhow::bail!("ASE_TRUSTED_LOCAL must be 0 or 1"),
        };
        let hosted = match std::env::var("ASE_BROWSER_ORIGIN") {
            Ok(origin) => Some(exact_https_origin(&origin)?),
            Err(std::env::VarError::NotPresent) => None,
            Err(error) => return Err(error.into()),
        };
        ensure!(
            !trusted_local || (!multi_user && hosted.is_none()),
            "trusted local access requires a direct single-user deployment"
        );
        let Some(path) = std::env::var_os("ASE_BROWSER_AUTH_DB") else {
            ensure!(
                !trusted_local && hosted.is_none(),
                "set ASE_BROWSER_AUTH_DB for browser authentication"
            );
            return Ok(None);
        };
        let origins = match hosted {
            Some(origin) => vec![origin],
            None => vec![
                format!("http://{address}"),
                format!("http://localhost:{}", address.port()),
            ],
        };
        let path = Path::new(&path);
        if let Some(monitoring_path) = monitoring_path {
            ensure!(
                !same_file(path, monitoring_path)?,
                "monitoring and browser authentication require separate database files"
            );
        }
        let recovery_email = std::env::var("ASE_RECOVERY_SMTP_DESTINATION")
            .map(Some)
            .or_else(|error| match error {
                std::env::VarError::NotPresent => Ok(None),
                other => Err(other),
            })
            .map_err(|_| anyhow::anyhow!("invalid ASE_RECOVERY_SMTP_DESTINATION"))
            .and_then(|selected| {
                crate::notify::recovery_email(&config.notifications, selected.as_deref())
            })
            .unwrap_or_else(|error| {
                eprintln!("A.S.E. email password recovery unavailable: {error}");
                None
            })
            .map(Arc::new);
        Ok(Some(Self {
            pool: open(path).await?,
            password_work: Arc::new(Semaphore::new(2)),
            origins,
            recovery_email,
            trusted_local,
            port: address.port(),
        }))
    }

    fn same_origin(&self, headers: &HeaderMap) -> bool {
        one_header(headers, header::ORIGIN.as_str()).is_some_and(|origin| {
            self.origins.iter().any(|valid| valid == origin)
                && (origin.starts_with("https://")
                    || one_header(headers, header::HOST.as_str())
                        .is_some_and(|host| origin.strip_prefix("http://") == Some(host)))
        })
    }

    fn trusted_request(&self, headers: &HeaderMap) -> bool {
        self.trusted_local
            && self.same_origin(headers)
            && one_header(headers, "sec-fetch-site") == Some("same-origin")
            && !headers.contains_key(header::AUTHORIZATION)
            && !proxy_headers(headers)
    }

    pub(super) fn request_allowed(
        &self,
        identity: &BrowserIdentity,
        headers: &HeaderMap,
        write: bool,
    ) -> bool {
        if identity.session.auth_method == "trusted_local"
            && (!self.trusted_local
                || proxy_headers(headers)
                || one_header(headers, "sec-fetch-site") != Some("same-origin")
                || !one_header(headers, header::REFERER.as_str()).is_some_and(|referer| {
                    self.origins.iter().any(|origin| {
                        referer
                            .strip_prefix(origin)
                            .is_some_and(|rest| rest.starts_with('/'))
                    })
                }))
        {
            return false;
        }
        !write
            || (self.same_origin(headers)
                && one_header(headers, "x-ase-csrf").is_some_and(|token| {
                    bool::from(
                        token
                            .as_bytes()
                            .ct_eq(identity.session.csrf_token.as_bytes()),
                    )
                }))
    }

    pub(super) async fn authenticate(
        &self,
        headers: &HeaderMap,
    ) -> HttpResult<Option<(BrowserIdentity, SessionKey)>> {
        let Some(key) = cookie_key(headers) else {
            return Ok(None);
        };
        let record: Option<StoredSession> = sqlx::query_as(
            "SELECT a.username, s.csrf, a.role, a.targets, s.local
             FROM browser_sessions s JOIN browser_accounts a ON a.username=s.username
             WHERE s.digest=? AND s.expires>? AND
             (s.local=0 OR (a.role='operator' AND (SELECT COUNT(*) FROM browser_accounts)=1))",
        )
        .bind(key.0.as_slice())
        .bind(now())
        .fetch_optional(&self.pool)
        .await
        .map_err(database_error)?;
        let Some(record) = record else {
            return Ok(None);
        };
        let identity = BrowserIdentity {
            session: BrowserSession {
                csrf_token: record.csrf,
                username: record.username,
                auth_method: if record.local {
                    "trusted_local"
                } else {
                    "password"
                },
            },
            role: session_role(&record.role).ok_or(StatusCode::INTERNAL_SERVER_ERROR)?,
            targets: serde_json::from_str(&record.targets)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        };
        Ok(Some((identity, key)))
    }

    async fn password_attempt(
        &self,
        account: Option<&StoredAccount>,
        login: &str,
        authenticate: bool,
    ) -> HttpResult<tokio::sync::OwnedSemaphorePermit> {
        let permit = self
            .password_work
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
        let bucket = match account {
            Some(account) if authenticate => format!("login:{}", account.username),
            Some(account) => format!("password:{}", account.username),
            // Anonymous attempts share finite buckets, regardless of submitted usernames.
            None => format!("unknown:{:02x}", Sha256::digest(login.as_bytes())[0]),
        };
        let mut transaction = self
            .pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(database_error)?;
        let timestamp = now();
        if authenticate
            && !spend_attempt(
                &mut transaction,
                "global",
                timestamp,
                GLOBAL_LOGIN_WINDOW,
                GLOBAL_LOGIN_LIMIT,
            )
            .await?
        {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        if !spend_attempt(
            &mut transaction,
            &bucket,
            timestamp,
            ACCOUNT_ATTEMPT_WINDOW,
            ACCOUNT_ATTEMPT_LIMIT,
        )
        .await?
        {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        transaction.commit().await.map_err(database_error)?;
        Ok(permit)
    }

    async fn account(&self, login: &str) -> HttpResult<Option<StoredAccount>> {
        sqlx::query_as("SELECT username, salt, verifier, revision FROM browser_accounts WHERE username=? OR email=?")
            .bind(login)
            .bind(login)
            .fetch_optional(&self.pool)
            .await
            .map_err(database_error)
    }
}

async fn spend_attempt(
    connection: &mut sqlx::SqliteConnection,
    bucket: &str,
    timestamp: i64,
    duration: i64,
    limit: i64,
) -> HttpResult<bool> {
    let cutoff = timestamp.saturating_sub(duration);
    let updated = sqlx::query(
        "INSERT INTO browser_attempts (bucket,started,attempts) VALUES (?,?,1)
         ON CONFLICT(bucket) DO UPDATE SET
           started=CASE WHEN started<=? THEN excluded.started ELSE started END,
           attempts=CASE WHEN started<=? THEN 1 ELSE attempts+1 END
         WHERE started<=? OR attempts<?",
    )
    .bind(bucket)
    .bind(timestamp)
    .bind(cutoff)
    .bind(cutoff)
    .bind(cutoff)
    .bind(limit)
    .execute(connection)
    .await
    .map_err(database_error)?;
    Ok(updated.rows_affected() == 1)
}

fn proxy_headers(headers: &HeaderMap) -> bool {
    headers.keys().any(|key| {
        let name = key.as_str();
        name == "forwarded"
            || name == "via"
            || name == "x-real-ip"
            || name.starts_with("x-forwarded-")
            || name.starts_with("x-ase-oidc-")
    })
}

pub(super) fn has_managed_project_accounts(config: &crate::Config) -> bool {
    config.project_api.enabled && !config.project_api.accounts.is_empty()
}

fn database_error(_: impl std::fmt::Display) -> StatusCode {
    StatusCode::SERVICE_UNAVAILABLE
}

fn one_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn cookie_key(headers: &HeaderMap) -> Option<SessionKey> {
    let mut proof = None;
    for header in headers.get_all(header::COOKIE) {
        for item in header.to_str().ok()?.split(';') {
            if let Some((name, value)) = item.trim().split_once('=')
                && name == COOKIE
                && proof.replace(value).is_some()
            {
                return None;
            }
        }
    }
    Some(SessionKey(proof_digest(proof?)?))
}

fn set_cookie(
    token: &str,
    max_age: Option<i64>,
) -> HttpResult<(StatusCode, [(axum::http::HeaderName, HeaderValue); 1])> {
    let suffix = max_age
        .map(|age| format!("; Max-Age={age}"))
        .unwrap_or_default();
    let value = HeaderValue::from_str(&format!("{COOKIE}={token}; {COOKIE_FLAGS}{suffix}"))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, value)]))
}

type CookieResult = HttpResult<(StatusCode, [(axum::http::HeaderName, HeaderValue); 1])>;

async fn status(State(app): State<Shared>) -> HttpResult<Json<AuthStatus>> {
    let setup_required = match &app.browser_auth {
        Some(auth) => {
            !sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM browser_accounts)")
                .fetch_one(&auth.pool)
                .await
                .map_err(database_error)?
        }
        None => false,
    };
    Ok(Json(AuthStatus {
        enabled: app.browser_auth.is_some(),
        setup_required,
        trusted_local_enabled: app
            .browser_auth
            .as_ref()
            .is_some_and(|auth| auth.trusted_local),
        sso_enabled: app.operator_gateway.is_some() || app.customer_gateway.is_some(),
        public_dashboard: app.public_dashboard,
        email_recovery_enabled: !setup_required
            && app
                .browser_auth
                .as_ref()
                .is_some_and(|auth| auth.recovery_email.is_some()),
    }))
}

async fn login(
    State(app): State<Shared>,
    headers: HeaderMap,
    input: std::result::Result<Json<Login>, JsonRejection>,
) -> CookieResult {
    let auth = app.browser_auth.as_ref().ok_or(StatusCode::NOT_FOUND)?;
    if !auth.same_origin(&headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    let Json(input) = input.map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    if input.password.len() > 1024 || input.username.len() > 254 {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let login = input.username.trim().to_ascii_lowercase();
    let account = auth.account(&login).await?;
    let permit = auth
        .password_attempt(account.as_ref(), &login, true)
        .await?;
    let (account, valid) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let valid = check_password(account.as_ref(), &input.password);
        (account, valid)
    })
    .await
    .map_err(database_error)?;
    let Some(account) = account.filter(|_| valid) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let ttl = if input.remember_me {
        REMEMBER_TTL
    } else {
        SESSION_TTL
    };
    let token = hex::encode(random_bytes().map_err(database_error)?);
    let csrf = hex::encode(random_bytes().map_err(database_error)?);
    let expires = now() + ttl;
    let key = proof_digest(&token).ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut session = auth
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .map_err(database_error)?;
    sqlx::query("DELETE FROM browser_sessions WHERE expires<=? OR digest=?")
        .bind(now())
        .bind(cookie_key(&headers).map(|key| key.0.to_vec()))
        .execute(&mut *session)
        .await
        .map_err(database_error)?;
    let saved = sqlx::query(
        "INSERT INTO browser_sessions (digest,username,csrf,expires,local)
         SELECT ?,username,?,?,0 FROM browser_accounts WHERE username=? AND revision=?",
    )
    .bind(key.as_slice())
    .bind(csrf)
    .bind(expires)
    .bind(&account.username)
    .bind(account.revision)
    .execute(&mut *session)
    .await
    .map_err(database_error)?
    .rows_affected();
    if saved != 1 {
        return Err(StatusCode::UNAUTHORIZED);
    }
    sqlx::query("DELETE FROM browser_attempts WHERE bucket=?")
        .bind(format!("login:{}", account.username))
        .execute(&mut *session)
        .await
        .map_err(database_error)?;
    session.commit().await.map_err(database_error)?;
    set_cookie(&token, input.remember_me.then_some(ttl))
}

fn check_password(account: Option<&StoredAccount>, password: &str) -> bool {
    let fallback = [0; 32];
    let salt = account.map_or(fallback.as_slice(), |record| record.salt.as_slice());
    let hash = account.map_or(fallback.as_slice(), |record| record.verifier.as_slice());
    bool::from(verifier(password, salt).as_slice().ct_eq(hash))
}

async fn local(
    State(app): State<Shared>,
    headers: HeaderMap,
    input: std::result::Result<Json<LocalActivation>, JsonRejection>,
) -> CookieResult {
    let auth = app.browser_auth.as_ref().ok_or(StatusCode::NOT_FOUND)?;
    if !auth.trusted_request(&headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    if has_managed_project_accounts(&current_config(&app).await?.config) {
        return Err(StatusCode::FORBIDDEN);
    }
    let Json(input) = input.map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    let digest = proof_digest(&input.proof).ok_or(StatusCode::UNAUTHORIZED)?;
    let token = hex::encode(random_bytes().map_err(database_error)?);
    let key = proof_digest(&token).ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let csrf = hex::encode(random_bytes().map_err(database_error)?);
    let timestamp = now();
    let mut transaction = auth.pool.begin().await.map_err(database_error)?;
    let removed = sqlx::query(
        "DELETE FROM browser_local_activation WHERE id=1 AND digest=? AND expires>? AND port=?",
    )
    .bind(digest.as_slice())
    .bind(timestamp)
    .bind(auth.port)
    .execute(&mut *transaction)
    .await
    .map_err(database_error)?
    .rows_affected();
    if removed != 1 {
        return Err(StatusCode::UNAUTHORIZED);
    }
    sqlx::query("DELETE FROM browser_sessions WHERE local=1 OR expires<=?")
        .bind(timestamp)
        .execute(&mut *transaction)
        .await
        .map_err(database_error)?;
    let saved = sqlx::query(
        "INSERT INTO browser_sessions (digest,username,csrf,expires,local)
         SELECT ?,username,?,?,1 FROM browser_accounts WHERE role='operator'
         AND (SELECT COUNT(*) FROM browser_accounts)=1",
    )
    .bind(key.as_slice())
    .bind(csrf)
    .bind(timestamp + SESSION_TTL)
    .execute(&mut *transaction)
    .await
    .map_err(database_error)?
    .rows_affected();
    transaction.commit().await.map_err(database_error)?;
    if saved != 1 {
        return Err(StatusCode::UNAUTHORIZED);
    }
    set_cookie(&token, None)
}

async fn logout(State(app): State<Shared>, key: Option<Extension<SessionKey>>) -> CookieResult {
    let Extension(key) = key.ok_or(StatusCode::FORBIDDEN)?;
    let auth = app.browser_auth.as_ref().ok_or(StatusCode::NOT_FOUND)?;
    sqlx::query("DELETE FROM browser_sessions WHERE digest=?")
        .bind(key.0.as_slice())
        .execute(&auth.pool)
        .await
        .map_err(database_error)?;
    set_cookie("", Some(0))
}

async fn password(
    State(app): State<Shared>,
    identity: Option<Extension<BrowserSession>>,
    input: std::result::Result<Json<PasswordChange>, JsonRejection>,
) -> CookieResult {
    let Extension(identity) = identity.ok_or(StatusCode::FORBIDDEN)?;
    let auth = app.browser_auth.as_ref().ok_or(StatusCode::NOT_FOUND)?;
    if identity.auth_method != "password" {
        return Err(StatusCode::FORBIDDEN);
    }
    let Json(input) = input.map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    if !valid_password(&input.new_password)
        || input.current_password.len() > 1024
        || input.current_password == input.new_password
    {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let Some(account) = auth.account(&identity.username).await? else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let permit = auth
        .password_attempt(Some(&account), &identity.username, false)
        .await?;
    let salt = random_bytes().map_err(database_error)?;
    let (account, hash) = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        let hash = check_password(Some(&account), &input.current_password)
            .then(|| verifier(&input.new_password, &salt));
        (account, hash)
    })
    .await
    .map_err(database_error)?;
    let hash = hash.ok_or(StatusCode::UNAUTHORIZED)?;
    let changed = replace_password(
        &auth.pool,
        &account.username,
        Some(account.revision),
        &salt,
        &hash,
        None,
    )
    .await
    .map_err(database_error)?;
    if !changed {
        return Err(StatusCode::CONFLICT);
    }
    set_cookie("", Some(0))
}

async fn request_password_recovery(
    State(app): State<Shared>,
    headers: HeaderMap,
    input: std::result::Result<Json<RecoveryRequest>, JsonRejection>,
) -> HttpResult<StatusCode> {
    let auth = app.browser_auth.as_ref().ok_or(StatusCode::NOT_FOUND)?;
    if !auth.same_origin(&headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    let relay = auth.recovery_email.clone().ok_or(StatusCode::NOT_FOUND)?;
    let Json(input) = input.map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    let login = input.login.trim().to_ascii_lowercase();
    if !(valid_username(&login) || valid_email(&login)) {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let pool = auth.pool.clone();
    {
        let mut connection = pool.acquire().await.map_err(database_error)?;
        if !spend_attempt(&mut connection, "recovery-email", now(), 60, 20).await? {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
    }
    let origin = auth.origins[0].clone();
    tokio::spawn(async move {
        if send_password_recovery(&pool, &relay, &origin, &login)
            .await
            .is_err()
        {
            eprintln!("A.S.E. could not deliver a password recovery email");
        }
    });
    Ok(StatusCode::NO_CONTENT)
}

async fn send_password_recovery(
    pool: &SqlitePool,
    relay: &crate::notify::EmailRelay,
    origin: &str,
    login: &str,
) -> Result<()> {
    let account: Option<(String, String)> = sqlx::query_as(
        "SELECT username,email FROM browser_accounts
         WHERE email IS NOT NULL AND (username=? OR email=?)",
    )
    .bind(login)
    .bind(login)
    .fetch_optional(pool)
    .await?;
    if let Some((username, email)) = account
        && let Some(code) = issue_recovery_code(pool, &username, false).await?
        && !relay
            .send_password_reset(&email, &format!("{origin}/#reset={code}"))
            .await?
    {
        let digest = proof_digest(&code).context("invalid issued recovery code")?;
        sqlx::query("DELETE FROM browser_password_recovery WHERE username=? AND digest=?")
            .bind(username)
            .bind(digest.as_slice())
            .execute(pool)
            .await?;
        anyhow::bail!("password recovery email was rejected by the relay");
    }
    Ok(())
}

async fn recover_password(
    State(app): State<Shared>,
    headers: HeaderMap,
    input: std::result::Result<Json<PasswordRecovery>, JsonRejection>,
) -> HttpResult<StatusCode> {
    let auth = app.browser_auth.as_ref().ok_or(StatusCode::NOT_FOUND)?;
    if !auth.same_origin(&headers) {
        return Err(StatusCode::FORBIDDEN);
    }
    let Json(input) = input.map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
    if !valid_password(&input.new_password) {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    {
        let mut connection = auth.pool.acquire().await.map_err(database_error)?;
        if !spend_attempt(&mut connection, "recovery", now(), 60, 30).await? {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
    }
    let digest = proof_digest(input.code.trim()).ok_or(StatusCode::UNAUTHORIZED)?;
    let (username, revision): (String, i64) = sqlx::query_as(
        "SELECT a.username,a.revision FROM browser_password_recovery r
         JOIN browser_accounts a ON a.username=r.username WHERE r.digest=? AND r.expires>?",
    )
    .bind(digest.as_slice())
    .bind(now())
    .fetch_optional(&auth.pool)
    .await
    .map_err(database_error)?
    .ok_or(StatusCode::UNAUTHORIZED)?;
    let permit = auth
        .password_work
        .clone()
        .try_acquire_owned()
        .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
    let salt = random_bytes().map_err(database_error)?;
    let hash = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        verifier(&input.new_password, &salt)
    })
    .await
    .map_err(database_error)?;
    if !replace_password(
        &auth.pool,
        &username,
        Some(revision),
        &salt,
        &hash,
        Some(&digest),
    )
    .await
    .map_err(database_error)?
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(StatusCode::NO_CONTENT)
}

pub(super) fn public_routes() -> Router<Shared> {
    Router::new()
        .route("/auth/status", get(status))
        .route("/auth/login", post(login))
        .route("/auth/local", post(local))
        .route(
            "/auth/request-password-recovery",
            post(request_password_recovery),
        )
        .route("/auth/recover-password", post(recover_password))
        .layer(DefaultBodyLimit::max(8 * 1024))
}

pub(super) fn protected_routes() -> Router<Shared> {
    Router::new()
        .route("/auth/logout", post(logout))
        .route("/auth/password", post(password))
        .layer(DefaultBodyLimit::max(8 * 1024))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_browser_cookies() {
        let token = "2".repeat(64);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("other=value; {COOKIE}={token}")).unwrap(),
        );
        assert_eq!(
            cookie_key(&headers).unwrap().0,
            proof_digest(&token).unwrap()
        );
        headers.append(
            header::COOKIE,
            HeaderValue::from_str(&format!("{COOKIE}={token}")).unwrap(),
        );
        assert!(cookie_key(&headers).is_none());
    }

    #[tokio::test]
    async fn limits_persist_and_expire_by_bucket() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("browser.sqlite3");
        let pool = open(&path).await?;
        let mut connection = pool.acquire().await?;
        assert!(
            spend_attempt(&mut connection, "account", 1000, 60, 2)
                .await
                .unwrap()
        );
        assert!(
            spend_attempt(&mut connection, "account", 1001, 60, 2)
                .await
                .unwrap()
        );
        assert!(
            !spend_attempt(&mut connection, "account", 1002, 60, 2)
                .await
                .unwrap()
        );
        drop(connection);
        pool.close().await;
        let pool = open(&path).await?;
        let mut connection = pool.acquire().await?;
        assert!(
            !spend_attempt(&mut connection, "account", 1059, 60, 2)
                .await
                .unwrap()
        );
        assert!(
            spend_attempt(&mut connection, "different", 1059, 60, 2)
                .await
                .unwrap()
        );
        assert!(
            spend_attempt(&mut connection, "account", 1060, 60, 2)
                .await
                .unwrap()
        );
        Ok(())
    }

    #[tokio::test]
    async fn sole_admin_setup_and_password_reset_fence_issued_access() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("browser.sqlite3");
        user_add(
            &path,
            "Operator",
            Some("Operator@example.invalid"),
            "sample initial password",
            "operator",
            &[],
            true,
        )
        .await?;
        let pool = open(&path).await?;
        let recovery = recovery_code(&path, "operator").await?;
        assert!(
            issue_recovery_code(&pool, "operator", false)
                .await?
                .is_none()
        );
        let digest: Vec<u8> = sqlx::query_scalar(
            "SELECT digest FROM browser_password_recovery WHERE username='operator'",
        )
        .fetch_one(&pool)
        .await?;
        assert_eq!(digest, proof_digest(&recovery).unwrap());
        let proof = local_activation(&path, 8787).await?;
        let activation: (Vec<u8>, i64) =
            sqlx::query_as("SELECT digest, port FROM browser_local_activation")
                .fetch_one(&pool)
                .await?;
        assert_eq!(activation.0, proof_digest(&proof).unwrap());
        assert_eq!(activation.1, 8787);
        sqlx::query(
            "INSERT INTO browser_sessions (digest,username,csrf,expires,local) VALUES (x'00','operator','csrf',1,0)",
        ).execute(&pool).await?;
        password_reset(&path, "operator", "replacement sample password").await?;
        for statement in [
            "SELECT COUNT(*) FROM browser_sessions",
            "SELECT COUNT(*) FROM browser_local_activation",
            "SELECT COUNT(*) FROM browser_password_recovery",
        ] {
            assert_eq!(
                sqlx::query_scalar::<_, i64>(statement)
                    .fetch_one(&pool)
                    .await?,
                0
            );
        }
        user_add(
            &path,
            "Reviewer",
            None,
            "reviewer sample password",
            "project_auditor",
            &[1],
            false,
        )
        .await?;
        assert!(local_activation(&path, 8787).await.is_err());
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn protects_database_and_recognizes_hard_link_aliases() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("browser.sqlite3");
        let alias = directory.path().join("alias.sqlite3");
        let pool = open(&path).await?;
        pool.close().await;
        assert_eq!(path.metadata()?.permissions().mode() & 0o077, 0);
        std::fs::hard_link(&path, &alias)?;
        assert!(same_file(&path, &alias)?);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
        assert!(open(&path).await.is_err());
        Ok(())
    }
}
