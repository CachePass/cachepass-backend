//! Outgoing email. Messages are sent from a background task so response
//! timing does not depend on SMTP latency (which would otherwise help
//! distinguish existing from non-existing accounts).

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use lettre::message::Mailbox;
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

use crate::config::{MailTransport, SmtpConfig, SmtpTls};
use crate::errors::AppError;

/// A plain-text email.
#[derive(Debug, Clone)]
pub struct Email {
    /// Recipient address.
    pub to: String,
    /// Subject line.
    pub subject: String,
    /// Plain-text body.
    pub body: String,
}

type SendFuture<'a> = Pin<Box<dyn Future<Output = Result<(), AppError>> + Send + 'a>>;

/// Delivery backend.
pub trait MailBackend: Send + Sync {
    /// Deliver one message.
    fn send(&self, email: Email) -> SendFuture<'_>;
}

/// SMTP delivery through lettre.
struct SmtpBackend {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Mailbox,
}

impl MailBackend for SmtpBackend {
    fn send(&self, email: Email) -> SendFuture<'_> {
        Box::pin(async move {
            let to: Mailbox = email.to.parse().map_err(|e| AppError::internal("mail recipient", e))?;
            let message = Message::builder()
                .from(self.from.clone())
                .to(to)
                .subject(email.subject)
                .body(email.body)
                .map_err(|e| AppError::internal("mail build", e))?;
            self.transport
                .send(message)
                .await
                .map_err(|e| AppError::internal("smtp send", e))?;
            Ok(())
        })
    }
}

/// Discards mail (email verification must be disabled).
struct DisabledBackend;

impl MailBackend for DisabledBackend {
    fn send(&self, _email: Email) -> SendFuture<'_> {
        Box::pin(async {
            tracing::warn!("mail transport disabled; message dropped");
            Ok(())
        })
    }
}

/// Captures messages in memory (integration tests).
#[derive(Default, Clone)]
pub struct MemoryBackend {
    messages: Arc<Mutex<Vec<Email>>>,
}

impl MemoryBackend {
    fn push(&self, email: Email) {
        if let Ok(mut messages) = self.messages.lock() {
            messages.push(email);
        }
    }

    /// Snapshot of captured messages.
    pub fn messages(&self) -> Vec<Email> {
        self.messages.lock().map(|m| m.clone()).unwrap_or_default()
    }
}

impl MailBackend for MemoryBackend {
    fn send(&self, email: Email) -> SendFuture<'_> {
        Box::pin(async move {
            self.push(email);
            Ok(())
        })
    }
}

/// Cloneable mailer handle.
#[derive(Clone)]
pub struct Mailer {
    backend: Arc<dyn MailBackend>,
    memory: Option<MemoryBackend>,
}

impl Mailer {
    /// Build from configuration.
    pub fn from_config(transport: &MailTransport, from: &str) -> Result<Self, AppError> {
        match transport {
            MailTransport::Smtp(smtp) => Ok(Self {
                backend: Arc::new(build_smtp(smtp, from)?),
                memory: None,
            }),
            MailTransport::Disabled => Ok(Self {
                backend: Arc::new(DisabledBackend),
                memory: None,
            }),
            MailTransport::Memory => {
                let memory = MemoryBackend::default();
                Ok(Self {
                    backend: Arc::new(memory.clone()),
                    memory: Some(memory),
                })
            }
        }
    }

    /// Captured messages when using the in-memory backend.
    pub fn captured(&self) -> Vec<Email> {
        self.memory.as_ref().map(MemoryBackend::messages).unwrap_or_default()
    }

    /// Queue a message for background delivery. Failures are logged without
    /// the recipient or body. The in-memory backend records synchronously so
    /// tests are deterministic.
    pub fn send_in_background(&self, email: Email) {
        if let Some(memory) = &self.memory {
            memory.push(email);
            return;
        }
        let backend = Arc::clone(&self.backend);
        tokio::spawn(async move {
            if let Err(err) = backend.send(email).await {
                tracing::error!(error = %err, "failed to deliver email");
            }
        });
    }
}

fn build_smtp(cfg: &SmtpConfig, from: &str) -> Result<SmtpBackend, AppError> {
    let builder = match cfg.tls {
        SmtpTls::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(&cfg.host),
        SmtpTls::StartTls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&cfg.host),
        SmtpTls::None => Ok(AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&cfg.host)),
    }
    .map_err(|e| AppError::internal("smtp transport", e))?;
    let mut builder = builder.port(cfg.port);
    if let (Some(user), Some(pass)) = (&cfg.username, &cfg.password) {
        builder = builder.credentials(Credentials::new(user.clone(), pass.clone()));
    }
    let from: Mailbox = from.parse().map_err(|e| AppError::internal("CACHEPASS_MAIL_FROM", e))?;
    Ok(SmtpBackend {
        transport: builder.build(),
        from,
    })
}
