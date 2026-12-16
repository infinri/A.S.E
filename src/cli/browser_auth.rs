use std::{
    io::{self, IsTerminal, Read},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use clap::{Subcommand, ValueEnum};

use crate::{api, config::Config, runtime::Database};

#[derive(Subcommand)]
pub(super) enum Command {
    /// Create the first operator account. Enter the password at the hidden prompt.
    Init {
        #[arg(long)]
        username: String,
        #[arg(long)]
        email: Option<String>,
    },
    /// Create a dashboard account with an existing authorization role.
    UserAdd {
        #[arg(long)]
        username: String,
        #[arg(long)]
        email: Option<String>,
        #[arg(long)]
        role: Role,
        /// Repeat for each registered project granted to a project auditor.
        #[arg(long = "target")]
        targets: Vec<i64>,
    },
    /// Reset an account's password and revoke its existing sessions.
    ResetPassword {
        #[arg(long)]
        username: String,
    },
    /// Issue a one-use recovery code that expires after 15 minutes.
    RecoveryCode {
        #[arg(long)]
        username: String,
    },
    /// Print a one-use sign-in link for an explicitly enabled local installation.
    Local {
        #[arg(long, default_value_t = 8787)]
        port: u16,
    },
}

#[derive(Clone, Copy, ValueEnum)]
pub(super) enum Role {
    Operator,
    Auditor,
    ProjectAuditor,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Operator => "operator",
            Self::Auditor => "auditor",
            Self::ProjectAuditor => "project_auditor",
        }
    }
}

fn password() -> Result<String> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        let password = rpassword::prompt_password("Password: ")?;
        let confirmation = rpassword::prompt_password("Confirm password: ")?;
        ensure!(
            password == confirmation,
            "password confirmation did not match"
        );
        return Ok(password);
    }

    let mut input = String::new();
    stdin.lock().take(4097).read_to_string(&mut input)?;
    ensure!(input.len() <= 4096, "password input exceeds 4096 bytes");
    if input.ends_with('\n') {
        input.pop();
        if input.ends_with('\r') {
            input.pop();
        }
    }
    ensure!(
        !input.contains(['\n', '\r']),
        "provide one password on stdin"
    );
    Ok(input)
}

pub(super) async fn run(command: Command, config: &Config, database: Option<&Path>) -> Result<()> {
    let path =
        PathBuf::from(std::env::var_os("ASE_BROWSER_AUTH_DB").context(
            "set ASE_BROWSER_AUTH_DB to a private dashboard authentication database path",
        )?);
    match command {
        Command::Init { username, email } => {
            api::auth_user_add(
                &path,
                &username,
                email.as_deref(),
                &password()?,
                "operator",
                &[],
                true,
            )
            .await?;
            println!("Initial dashboard administrator created.");
        }
        Command::UserAdd {
            username,
            email,
            role,
            targets,
        } => {
            if matches!(role, Role::ProjectAuditor) {
                ensure!(
                    !targets.is_empty(),
                    "select at least one registered project"
                );
                let database = Database::open_without_migrations(config, database).await?;
                let registered = database.advisory().list_targets().await?;
                ensure!(
                    targets
                        .iter()
                        .all(|id| registered.iter().any(|target| target.id == *id)),
                    "all granted projects must already be registered"
                );
            }
            api::auth_user_add(
                &path,
                &username,
                email.as_deref(),
                &password()?,
                role.name(),
                &targets,
                false,
            )
            .await?;
            println!("Dashboard account created.");
        }
        Command::ResetPassword { username } => {
            api::auth_password_reset(&path, &username, &password()?).await?;
            println!("Dashboard password reset and existing sessions revoked.");
        }
        Command::RecoveryCode { username } => {
            println!("{}", api::auth_recovery_code(&path, &username).await?);
        }
        Command::Local { port } => {
            ensure!(
                std::env::var("ASE_TRUSTED_LOCAL").is_ok_and(|setting| setting == "1")
                    && std::env::var_os("ASE_BROWSER_ORIGIN").is_none()
                    && std::env::var_os("ASE_OPERATOR_GATEWAY_CONFIG").is_none(),
                "enable trusted local access only on a direct, single-user dashboard"
            );
            ensure!(port > 0, "provide the running dashboard's loopback port");
            let proof = api::auth_local_activation(&path, port).await?;
            println!("http://127.0.0.1:{port}/#local={proof}");
        }
    }
    Ok(())
}
