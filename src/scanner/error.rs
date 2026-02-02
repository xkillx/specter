use std::fmt;
use std::io;

#[derive(Debug)]
pub enum ScanError {
    ConnectionTimeout,
    InvalidTarget(String),
    NetworkError(io::Error),
    DnsResolutionFailed(String),
}

impl std::error::Error for ScanError {}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ScanError::ConnectionTimeout => write!(f, "Connection timed out"),
            ScanError::InvalidTarget(t) => write!(f, "Invalid target: {}", t),
            ScanError::NetworkError(e) => write!(f, "Network error: {}", e),
            ScanError::DnsResolutionFailed(t) => write!(f, "Failed to resolve: {}", t),
        }
    }
}

impl From<io::Error> for ScanError {
    fn from(err: io::Error) -> Self {
        ScanError::NetworkError(err)
    }
}
