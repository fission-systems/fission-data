//! The error classes of the rules being checked.
//!
//! Some failures become a validation message and the run continues, others
//! stop it. Which is which depends on the class of the failure, so the class
//! is part of the error.

use std::fmt;
use std::path::Path;

use crate::repr::repr_str;
use crate::value::Value;

/// What went wrong, at the granularity the callers select on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A value that is well typed but not acceptable.
    Value,
    /// Text that is not JSON.
    Json,
    /// Bytes that are not UTF-8.
    Unicode,
    /// A file that is not a valid FPK1 pack.
    Fpk,
    /// A file that cannot be read.
    Os,
    /// A table without a required key.
    Key,
    /// A value of the wrong type for the operation.
    Type,
}

#[derive(Debug, Clone)]
pub struct Error {
    pub kind: Kind,
    pub message: String,
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn new(kind: Kind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: message.into(),
        }
    }

    pub fn value(message: impl Into<String>) -> Self {
        Self::new(Kind::Value, message)
    }

    pub fn fpk(message: impl Into<String>) -> Self {
        Self::new(Kind::Fpk, message)
    }

    pub fn type_error(message: impl Into<String>) -> Self {
        Self::new(Kind::Type, message)
    }

    pub fn key(name: &str) -> Self {
        Self::new(Kind::Key, repr_str(name))
    }

    /// A lookup of `key` that found nothing.
    pub fn missing(key: &Value) -> Self {
        Self::new(Kind::Key, key.repr())
    }

    pub fn os(error: &std::io::Error, path: &Path) -> Self {
        let text = error.to_string();
        let path = repr_str(&path.to_string_lossy());
        let message = match error.raw_os_error() {
            Some(code) => {
                let reason = text.split(" (os error").next().unwrap_or(&text);
                format!("[Errno {code}] {reason}: {path}")
            }
            None => format!("{text}: {path}"),
        };
        Self::new(Kind::Os, message)
    }

    /// Whether the error is a `Value` error or one of its refinements.
    pub fn is_value(&self) -> bool {
        matches!(
            self.kind,
            Kind::Value | Kind::Json | Kind::Unicode | Kind::Fpk
        )
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for Error {}
