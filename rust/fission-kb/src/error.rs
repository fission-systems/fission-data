use std::fmt;
use std::io;

use crate::canonical::CanonicalError;
use crate::fpk2::Fpk2Error;
use crate::fpk3::deep::Fpk3Error;

/// Unified error type for the Fission KB reference reader.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Json(serde_json::Error),
    Canonical(CanonicalError),
    Fpk2(Fpk2Error),
    Fpk3(Fpk3Error),
    Generation(String),
    Alias(String),
    Target(String),
    Trust(String),
    Detection(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::Json(error) => write!(f, "JSON error: {error}"),
            Self::Canonical(error) => write!(f, "canonical JSON error: {error}"),
            Self::Fpk2(error) => write!(f, "FPK2 error: {error}"),
            Self::Fpk3(error) => write!(f, "FPK3 error: {error}"),
            Self::Generation(message) => write!(f, "generation error: {message}"),
            Self::Alias(message) => write!(f, "alias error: {message}"),
            Self::Target(message) => write!(f, "target context error: {message}"),
            Self::Trust(message) => write!(f, "trust error: {message}"),
            Self::Detection(message) => write!(f, "detection error: {message}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for Error {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

impl From<CanonicalError> for Error {
    fn from(error: CanonicalError) -> Self {
        Self::Canonical(error)
    }
}

impl From<Fpk2Error> for Error {
    fn from(error: Fpk2Error) -> Self {
        Self::Fpk2(error)
    }
}

impl From<Fpk3Error> for Error {
    fn from(error: Fpk3Error) -> Self {
        Self::Fpk3(error)
    }
}

pub type Result<T> = std::result::Result<T, Error>;
