use std::time::Duration;

use anyhow::{Result, anyhow, ensure};
use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use serde::Deserialize;

use super::{NotificationKind, evaluation_message, evaluation_subject, read_env};
use crate::store::notifications::{DeliveryLease, DeliveryOutcome};

const SEND_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EmailDestination {
    smtp_host: String,
    tls: EmailTls,
    from: String,
    to: String,
    username_env: String,
    password_env: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum EmailTls {
    Implicit,
    Starttls,
}

pub(super) struct PreparedEmail {
    relay: EmailRelay,
    to: Mailbox,
}

pub(crate) struct EmailRelay {
    mailer: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

enum Submission {
    Accepted,
    Rejected { permanent: bool },
    Unconfirmed,
}

impl EmailDestination {
    pub(super) fn prepare(&self) -> Result<PreparedEmail> {
        Ok(PreparedEmail {
            to: parse_mailbox(&self.to)?,
            relay: self.prepare_relay()?,
        })
    }

    pub(super) fn prepare_relay(&self) -> Result<EmailRelay> {
        ensure!(
            smtp_hostname(&self.smtp_host),
            "invalid email relay hostname"
        );
        let from = parse_mailbox(&self.from)?;
        let username = read_env(&self.username_env)?;
        let password = read_env(&self.password_env)?;
        ensure!(
            [&username, &password].iter().all(|value| {
                !value.is_empty() && value.len() <= 4096 && !value.chars().any(char::is_control)
            }),
            "invalid email relay credentials"
        );
        let builder = match self.tls {
            EmailTls::Implicit => AsyncSmtpTransport::<Tokio1Executor>::relay(&self.smtp_host),
            EmailTls::Starttls => {
                AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&self.smtp_host)
            }
        }
        .map_err(|_| anyhow!("could not initialize the notification SMTP client"))?;
        Ok(EmailRelay {
            mailer: builder
                .credentials(Credentials::new(username, password))
                .timeout(Some(SEND_TIMEOUT))
                .build(),
            from,
        })
    }
}

fn smtp_hostname(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && host.parse::<std::net::IpAddr>().is_err()
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn parse_mailbox(value: &str) -> Result<Mailbox> {
    ensure!(
        !value.is_empty() && value.len() <= 512 && !value.chars().any(char::is_control),
        "invalid email notification address"
    );
    value
        .parse()
        .map_err(|_| anyhow!("invalid email notification address"))
}

impl PreparedEmail {
    fn message(
        &self,
        lease: &DeliveryLease,
        kind: NotificationKind,
        changes: Option<&std::collections::BTreeMap<crate::store::notifications::Reason, usize>>,
    ) -> Result<Message> {
        let mut body = evaluation_message(lease, kind);
        if let Some(changes) = changes {
            body.push_str(&format!(
                "\nFinding changes: {}",
                super::change_text(changes)
            ));
        }
        Message::builder()
            .from(self.relay.from.clone())
            .to(self.to.clone())
            .subject(evaluation_subject(lease, kind))
            .message_id(Some(format!("<ase-{}@ase.invalid>", lease.idempotency_key)))
            .body(body)
            .map_err(|_| anyhow!("could not construct notification message"))
    }

    pub(super) async fn send(
        &self,
        lease: &DeliveryLease,
        kind: NotificationKind,
        changes: Option<&std::collections::BTreeMap<crate::store::notifications::Reason, usize>>,
    ) -> DeliveryOutcome {
        let Ok(message) = self.message(lease, kind, changes) else {
            return DeliveryOutcome::PermanentFailure;
        };
        self.relay.send(message).await
    }
}

impl EmailRelay {
    pub(crate) async fn send_password_reset(&self, recipient: &str, link: &str) -> Result<bool> {
        let address = recipient
            .parse::<lettre::Address>()
            .map_err(|_| anyhow!("invalid password recovery address"))?;
        let message = Message::builder()
            .from(self.from.clone())
            .to(Mailbox::new(None, address))
            .subject("Reset your A.S.E. password")
            .body(format!(
                "Open the link below to reset your A.S.E. password. It expires in 15 minutes and can be used once.\n\n{link}\n\nIf you did not request a reset, you can ignore this email."
            ))
            .map_err(|_| anyhow!("could not construct password recovery email"))?;
        match self.submit(message).await {
            Submission::Accepted => Ok(true),
            Submission::Rejected { .. } => Ok(false),
            Submission::Unconfirmed => {
                anyhow::bail!("password recovery email acceptance could not be confirmed")
            }
        }
    }

    async fn send(&self, message: Message) -> DeliveryOutcome {
        match self.submit(message).await {
            Submission::Accepted => DeliveryOutcome::Delivered,
            Submission::Rejected { permanent: true } => DeliveryOutcome::PermanentFailure,
            _ => DeliveryOutcome::Retry { retry_after: None },
        }
    }

    async fn submit(&self, message: Message) -> Submission {
        match tokio::time::timeout(SEND_TIMEOUT, self.mailer.send(message)).await {
            Ok(Ok(_)) => Submission::Accepted,
            Ok(Err(error)) if error.status().is_some() => Submission::Rejected {
                permanent: error.is_permanent(),
            },
            _ => Submission::Unconfirmed,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::{IpAddr, Ipv4Addr, TcpListener};
    use std::thread;

    use super::*;

    fn fixture_lease() -> DeliveryLease {
        DeliveryLease {
            id: 1,
            destination: "email".into(),
            evaluation_id: 2,
            target_id: 3,
            attempt: 1,
            expires_at: 100,
            urgent_priority: Some(2),
            remediation_id: None,
            idempotency_key: "stable".into(),
        }
    }

    fn fixture_destination(mailer: AsyncSmtpTransport<Tokio1Executor>) -> Result<PreparedEmail> {
        Ok(PreparedEmail {
            relay: EmailRelay {
                mailer,
                from: parse_mailbox("ase@example.org")?,
            },
            to: parse_mailbox("triage@example.org")?,
        })
    }

    #[test]
    fn validates_relay_host_and_single_mailboxes() {
        assert!(smtp_hostname("smtp.example.org"));
        for name in [
            "http://smtp.example.org",
            "smtp.example.org:587",
            "127.0.0.1",
            "foo..bar",
            "-smtp.example.org",
        ] {
            assert!(!smtp_hostname(name), "{name}");
        }
        assert!(parse_mailbox("triage@example.org").is_ok());
        assert!(parse_mailbox("triage@example.org, other@example.org").is_err());
        assert!(parse_mailbox("triage@example.org\r\nBcc: other@example.org").is_err());
    }

    #[tokio::test]
    async fn starttls_never_sends_to_a_relay_that_omits_the_extension() -> Result<()> {
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let listener = TcpListener::bind((loopback, 0))?;
        let port = listener.local_addr()?.port();
        let server = thread::spawn(move || -> std::io::Result<String> {
            let (mut stream, _) = listener.accept()?;
            stream.set_read_timeout(Some(Duration::from_secs(3)))?;
            stream.write_all(b"220 ase.fixture ESMTP\r\n")?;
            let mut stream = BufReader::new(stream);
            let mut transcript = String::new();
            stream.read_line(&mut transcript)?;
            stream.get_mut().write_all(b"250 ase.fixture\r\n")?;
            let _ = stream.read_line(&mut transcript);
            Ok(transcript)
        });

        let mailer = AsyncSmtpTransport::<Tokio1Executor>::starttls_relay("127.0.0.1")?
            .port(port)
            .credentials(Credentials::new("fake-user".into(), "fake-secret".into()))
            .timeout(Some(Duration::from_secs(3)))
            .build();
        let endpoint = fixture_destination(mailer)?;
        assert!(matches!(
            endpoint
                .send(&fixture_lease(), NotificationKind::Advisory, None)
                .await,
            DeliveryOutcome::Retry { retry_after: None }
        ));
        let transcript = server.join().unwrap()?;
        assert!(transcript.starts_with("EHLO "), "{transcript}");
        assert!(!transcript.contains("AUTH"));
        assert!(!transcript.contains("MAIL FROM"));
        Ok(())
    }

    #[tokio::test]
    async fn smtp_acceptance_and_failures_use_the_outbox_contract() -> Result<()> {
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let listener = TcpListener::bind((loopback, 0))?;
        let port = listener.local_addr()?.port();
        let server = thread::spawn(move || -> std::io::Result<Vec<String>> {
            let mut messages = Vec::new();
            for final_response in [
                b"451 temporary\r\n".as_slice(),
                b"550 rejected\r\n",
                b"250 queued\r\n",
            ] {
                let (mut stream, _) = listener.accept()?;
                stream.set_read_timeout(Some(Duration::from_secs(3)))?;
                stream.write_all(b"220 ase.fixture ESMTP\r\n")?;
                let mut stream = BufReader::new(stream);
                let mut body = String::new();
                loop {
                    let mut line = String::new();
                    if stream.read_line(&mut line)? == 0 {
                        break;
                    }
                    let response = match line.split_whitespace().next() {
                        Some("EHLO" | "MAIL" | "RCPT") => b"250 ok\r\n".as_slice(),
                        Some("DATA") => {
                            stream.get_mut().write_all(b"354 enter message\r\n")?;
                            loop {
                                let mut chunk = String::new();
                                if stream.read_line(&mut chunk)? == 0 || chunk == ".\r\n" {
                                    break;
                                }
                                body.push_str(&chunk);
                            }
                            final_response
                        }
                        Some("QUIT") => {
                            stream.get_mut().write_all(b"221 bye\r\n")?;
                            break;
                        }
                        _ => b"500 unexpected command\r\n",
                    };
                    stream.get_mut().write_all(response)?;
                }
                messages.push(body);
            }
            Ok(messages)
        });

        // Exercise SMTP status handling against an inert receiver. The
        // configured destination only constructs certificate-verified relays.
        let mailer = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous("127.0.0.1")
            .port(port)
            .timeout(Some(Duration::from_secs(3)))
            .build();
        let destination = fixture_destination(mailer)?;
        let mut lease = fixture_lease();
        let first = destination
            .send(&lease, NotificationKind::Advisory, None)
            .await;
        lease.attempt = 2;
        let second = destination
            .send(&lease, NotificationKind::Advisory, None)
            .await;
        lease.attempt = 3;
        let third = destination
            .send(&lease, NotificationKind::Advisory, None)
            .await;
        let messages = server.join().unwrap()?;
        assert!(matches!(
            first,
            DeliveryOutcome::Retry { retry_after: None }
        ));
        assert!(matches!(second, DeliveryOutcome::PermanentFailure));
        assert!(matches!(third, DeliveryOutcome::Delivered));
        for message in messages {
            assert!(
                message.contains("Message-ID: <ase-stable@ase.invalid>"),
                "{message}"
            );
            assert!(
                message.contains("Subject: P0: A.S.E. advisory evaluation #2"),
                "{message}"
            );
            assert!(
                message.contains("P0: A.S.E. advisory evaluation #2 is available for target #3"),
                "{message}"
            );
            assert!(!message.contains("fake-secret"));
        }
        Ok(())
    }
}
