//! Failures and the exit codes they end the CLI with (spec §2.7B): `1` a general or API error, `2` a usage or CLI
//! (configuration) error, `3` the daemon is unreachable, `4` a conflict or safety guard (`persistent_sandbox`,
//! `upper_corrupt`, ...). A command's own exit code (`exec`, `run`, `shell`) is passed through unchanged instead.

use crate::http::ApiError;
use serde_json::{json, Map, Value};

pub const EXIT_GENERAL: i32 = 1;
pub const EXIT_USAGE: i32 = 2;
pub const EXIT_UNREACHABLE: i32 = 3;
pub const EXIT_CONFLICT: i32 = 4;

/// Error codes that are guards rather than failures, whatever their HTTP status (a `507 persistent_quota_exceeded`
/// is a ceiling the operator set, like a `409`).
const GUARD_CODES: &[&str] = &[
    "persistent_sandbox",
    "upper_corrupt",
    "persistent_quota_exceeded",
    "name_conflict",
    "must_be_stopped",
    "not_persistent",
    "not_exportable",
    "snapshot_requires_stop",
    "exists",
];

#[derive(Debug, Clone)]
pub struct Fail {
    pub exit: i32,
    pub code: String,
    pub message: String,
    /// The HTTP status of a daemon error.
    pub status: Option<u16>,
    /// Extra fields of the daemon's error object (`used_bytes`, `cap_bytes`, ...), kept for `--json`.
    pub extra: Map<String, Value>,
}

impl Fail {
    pub fn new(exit: i32, code: impl Into<String>, message: impl Into<String>) -> Fail {
        Fail {
            exit,
            code: code.into(),
            message: message.into(),
            status: None,
            extra: Map::new(),
        }
    }

    pub fn usage(code: impl Into<String>, message: impl Into<String>) -> Fail {
        Fail::new(EXIT_USAGE, code, message)
    }

    pub fn general(code: impl Into<String>, message: impl Into<String>) -> Fail {
        Fail::new(EXIT_GENERAL, code, message)
    }

    pub fn conflict(code: impl Into<String>, message: impl Into<String>) -> Fail {
        Fail::new(EXIT_CONFLICT, code, message)
    }

    /// `{"error": {"code", "message", "status"?, ...extra}}`.
    pub fn to_json(&self) -> Value {
        let mut o = self.extra.clone();
        o.insert("code".into(), json!(self.code));
        o.insert("message".into(), json!(self.message));
        if let Some(s) = self.status {
            o.insert("status".into(), json!(s));
        }
        json!({ "error": Value::Object(o) })
    }
}

impl From<ApiError> for Fail {
    fn from(e: ApiError) -> Fail {
        match e {
            ApiError::Unreachable(m) => Fail::new(EXIT_UNREACHABLE, "daemon_unreachable", m),
            ApiError::Network(m) => Fail::general("connection_lost", m),
            ApiError::Timeout(m) => Fail::general("timeout", m),
            ApiError::BadAnswer(m) => Fail::general("bad_response", m),
            ApiError::Status {
                status,
                code,
                message,
                extra,
            } => {
                let exit = if status == 409 || GUARD_CODES.contains(&code.as_str()) {
                    EXIT_CONFLICT
                } else {
                    EXIT_GENERAL
                };
                Fail {
                    exit,
                    code,
                    message,
                    status: Some(status),
                    extra,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::status_error;

    #[test]
    fn exit_codes_follow_the_kind_of_failure() {
        assert_eq!(
            Fail::from(ApiError::Unreachable("x".into())).exit,
            EXIT_UNREACHABLE
        );
        assert_eq!(Fail::from(ApiError::Timeout("x".into())).exit, EXIT_GENERAL);
        let guard = Fail::from(status_error(
            409,
            br#"{"error":{"code":"persistent_sandbox","message":"m"}}"#,
        ));
        assert_eq!(
            (guard.exit, guard.code.as_str()),
            (EXIT_CONFLICT, "persistent_sandbox")
        );
        let quota = Fail::from(status_error(
            507,
            br#"{"error":{"code":"persistent_quota_exceeded","message":"m","cap_bytes":1}}"#,
        ));
        assert_eq!(quota.exit, EXIT_CONFLICT);
        assert_eq!(quota.to_json()["error"]["cap_bytes"], 1);
        assert_eq!(quota.to_json()["error"]["status"], 507);
        let other = Fail::from(status_error(
            503,
            br#"{"error":{"code":"capacity_exhausted","message":"m"}}"#,
        ));
        assert_eq!(other.exit, EXIT_GENERAL);
    }
}
