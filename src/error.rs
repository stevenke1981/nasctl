use serde_json::{Value, json};

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Something did not work; the message says what.
    #[error("{0}")]
    Failed(String),
    /// DSM answered with an error code.
    #[error("{api} {method}: DSM error {code} ({})", describe(*.code))]
    Dsm {
        api: String,
        method: String,
        code: i64,
        /// DSM's `error.errors`, if it sent any.
        details: Value,
    },
    #[error("{0}")]
    Usage(String),
    /// A value or a confirmation is missing and nobody can be asked.
    #[error("{message}")]
    NeedInput {
        message: String,
        missing: Vec<String>,
    },
    #[error("not confirmed; nothing was changed")]
    Declined,
    #[error("DSM rejected the sign-in: {0}")]
    SignIn(String),
    #[error(
        "DSM blocked this computer's address (auto block); remove it from the block list from another address"
    )]
    AutoBlocked,
    #[error("{0}")]
    Unreachable(String),
    #[error("the TLS certificate of {origin} changed (expected {expected}, got {actual})")]
    CertificateChanged {
        origin: String,
        expected: String,
        actual: String,
    },
    /// A write reached a connection that only allows reads.
    #[error("{0} changes the NAS and is not allowed here")]
    ReadOnly(String),
}

impl Error {
    pub fn failed(message: impl Into<String>) -> Self {
        Error::Failed(message.into())
    }
    pub fn need(message: impl Into<String>, missing: &[&str]) -> Self {
        Error::NeedInput {
            message: message.into(),
            missing: missing.iter().map(|s| s.to_string()).collect(),
        }
    }
    /// Whether DSM says that this API, method or version does not exist.
    pub fn is_unsupported(&self) -> bool {
        matches!(
            self,
            Error::Dsm {
                code: 102..=104,
                ..
            }
        )
    }
    pub fn exit_code(&self) -> u8 {
        match self {
            Error::Failed(_) | Error::Dsm { .. } | Error::Declined | Error::ReadOnly(_) => 1,
            Error::Usage(_) => 2,
            Error::NeedInput { .. } => 3,
            Error::SignIn(_) => 4,
            Error::AutoBlocked => 5,
            Error::Unreachable(_) => 6,
            Error::CertificateChanged { .. } => 7,
        }
    }
    pub fn kind(&self) -> &'static str {
        match self {
            Error::Failed(_) => "failed",
            Error::Dsm { .. } => "dsm",
            Error::Usage(_) => "usage",
            Error::NeedInput { .. } => "need_input",
            Error::Declined => "declined",
            Error::SignIn(_) => "sign_in",
            Error::AutoBlocked => "auto_blocked",
            Error::Unreachable(_) => "unreachable",
            Error::CertificateChanged { .. } => "certificate_changed",
            Error::ReadOnly(_) => "read_only",
        }
    }
    pub fn to_json(&self) -> Value {
        let mut error = json!({
            "kind": self.kind(),
            "message": self.to_string(),
            "exit_code": self.exit_code(),
        });
        match self {
            Error::Dsm { code, details, .. } => {
                error["code"] = json!(code);
                error["details"] = details.clone();
            }
            Error::NeedInput { missing, .. } => error["missing"] = json!(missing),
            _ => {}
        }
        json!({ "error": error })
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Failed(e.to_string())
    }
}

fn describe(code: i64) -> &'static str {
    match code {
        102 => "no such API",
        103 => "no such method",
        104 => "version not supported",
        105 => "insufficient privilege",
        106 => "session timed out",
        107 => "session replaced by another sign-in",
        114 => "missing parameter",
        119 => "session not found",
        120 => "invalid parameter",
        _ => "see the DSM log",
    }
}
