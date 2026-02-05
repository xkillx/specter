//! Centralized error handling for Specter
//!
//! This module provides user-friendly error messages with actionable suggestions,
//! proper exit codes, and graceful degradation.

use std::fmt;
use std::io;

/// Exit codes for Specter
pub const EXIT_SUCCESS: i32 = 0;
pub const EXIT_GENERAL_ERROR: i32 = 1;
pub const EXIT_DNS_FAILED: i32 = 2;
pub const EXIT_CONNECTION_FAILED: i32 = 3;
pub const EXIT_INVALID_INPUT: i32 = 4;
pub const EXIT_IO_ERROR: i32 = 5;
pub const EXIT_DATABASE_ERROR: i32 = 6;

/// Specter error categories
#[derive(Debug)]
pub enum SpecterError {
    /// Network-related errors (DNS failures, connection timeouts, etc.)
    Network(NetworkError),

    /// Protocol-related errors (malformed responses, unexpected behavior)
    Protocol(ProtocolError),

    /// Configuration errors (invalid port ranges, missing files)
    Config(ConfigError),

    /// Fingerprinting errors (database errors, invalid patterns)
    Fingerprint(FingerprintError),

    /// IO errors (file permissions, disk space)
    Io(IoError),
}

impl SpecterError {
    /// Get the exit code for this error
    pub fn exit_code(&self) -> i32 {
        match self {
            SpecterError::Network(e) => e.exit_code(),
            SpecterError::Protocol(e) => e.exit_code(),
            SpecterError::Config(e) => e.exit_code(),
            SpecterError::Fingerprint(e) => e.exit_code(),
            SpecterError::Io(e) => e.exit_code(),
        }
    }

    /// Get a user-friendly error message with suggestions
    pub fn display(&self) -> String {
        match self {
            SpecterError::Network(e) => e.display(),
            SpecterError::Protocol(e) => e.display(),
            SpecterError::Config(e) => e.display(),
            SpecterError::Fingerprint(e) => e.display(),
            SpecterError::Io(e) => e.display(),
        }
    }
}

impl fmt::Display for SpecterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.display())
    }
}

impl std::error::Error for SpecterError {}

/// Network-related errors
#[derive(Debug)]
pub enum NetworkError {
    DnsFailed { host: String },
    ConnectionRefused { host: String, port: u16 },
    ConnectionTimeout { host: String, port: u16, timeout_ms: u64 },
    HostUnreachable { host: String },
}

impl NetworkError {
    fn exit_code(&self) -> i32 {
        match self {
            NetworkError::DnsFailed { .. } => EXIT_DNS_FAILED,
            NetworkError::ConnectionRefused { .. } => EXIT_CONNECTION_FAILED,
            NetworkError::ConnectionTimeout { .. } => EXIT_CONNECTION_FAILED,
            NetworkError::HostUnreachable { .. } => EXIT_CONNECTION_FAILED,
        }
    }

    pub fn display(&self) -> String {
        match self {
            NetworkError::DnsFailed { host } => {
                format!(
                    "Error: Failed to resolve hostname '{}'

  The DNS lookup failed because the hostname does not exist or is
  temporarily unreachable.

  Suggestions:
    • Check the hostname for typos
    • Verify the target is reachable: ping {}
    • Try using an IP address directly
    • Check your DNS configuration

  Exit code: {} (DNS resolution failed)",
                    host, host, EXIT_DNS_FAILED
                )
            }
            NetworkError::ConnectionRefused { host, port } => {
                format!(
                    "Error: Connection refused to {} on port {}

  The target actively refused the connection. This usually means:
    • No service is listening on this port
    • A firewall is blocking the connection
    • The service is temporarily down

  Suggestions:
    • Verify the port is correct
    • Check if a firewall is blocking connections
    • Try a different port
    • Use nmap to verify: nmap -p {} {}

  Exit code: {} (Connection failed)",
                    host, port, port, host, EXIT_CONNECTION_FAILED
                )
            }
            NetworkError::ConnectionTimeout { host, port, timeout_ms } => {
                format!(
                    "Error: Connection timeout to {} on port {} ({}ms)

  The connection attempt timed out. This usually means:
    • The host is unreachable
    • A firewall is dropping packets
    • Network congestion

  Suggestions:
    • Check your network connection
    • Increase timeout with: --timeout {}
    • Verify the target is reachable: ping {}
    • Check for firewall rules

  Exit code: {} (Connection failed)",
                    host, port, timeout_ms, timeout_ms * 2, host, EXIT_CONNECTION_FAILED
                )
            }
            NetworkError::HostUnreachable { host } => {
                format!(
                    "Error: Host '{}' is unreachable

  The target host could not be reached. This usually means:
    • No route to the host
    • Network is down
    • Routing issues

  Suggestions:
    • Check your network connection
    • Ping the host to verify connectivity
    • Check routing tables: tracerate {}

  Exit code: {} (Connection failed)",
                    host, host, EXIT_CONNECTION_FAILED
                )
            }
        }
    }
}

/// Protocol-related errors
#[derive(Debug)]
pub enum ProtocolError {
    MalformedResponse { protocol: String, details: String },
    UnexpectedBehavior { protocol: String, details: String },
    ProbeFailed { protocol: String, reason: String },
}

impl ProtocolError {
    fn exit_code(&self) -> i32 {
        EXIT_GENERAL_ERROR
    }

    pub fn display(&self) -> String {
        match self {
            ProtocolError::MalformedResponse { protocol, details } => {
                format!(
                    "Warning: Malformed {} response: {}

  The service responded with unexpected data. This may indicate:
    • A non-standard service implementation
    • A misconfigured server
    • An Intrusion Detection System (IDS) responding

  This error will not stop the scan. Other probes will continue.",
                    protocol, details
                )
            }
            ProtocolError::UnexpectedBehavior { protocol, details } => {
                format!(
                    "Warning: Unexpected behavior during {} probing: {}

  The service behaved unexpectedly. Continuing with other probes.

  Suggestions:
    • This may be a custom or non-standard service
    • Use --verbose for more details
    • Report this if you believe it's a bug",
                    protocol, details
                )
            }
            ProtocolError::ProbeFailed { protocol, reason } => {
                format!(
                    "Warning: {} probe failed: {}

  The probe could not be completed. Continuing with other probes.

  Suggestions:
    • Check if the service supports this protocol
    • Try increasing probe timeout: --probe-timeout 5000
    • Use --verbose for debugging information",
                    protocol, reason
                )
            }
        }
    }
}

/// Configuration errors
#[derive(Debug)]
pub enum ConfigError {
    InvalidPortRange { range: String, reason: String },
    InvalidTimeout { value: String, reason: String },
    InvalidConcurrency { value: String, reason: String },
    MissingFile { path: String },
    ParseError { file: String, error: String },
}

impl ConfigError {
    fn exit_code(&self) -> i32 {
        EXIT_INVALID_INPUT
    }

    pub fn display(&self) -> String {
        match self {
            ConfigError::InvalidPortRange { range, reason } => {
                format!(
                    "Error: Invalid port range '{}': {}

  Port ranges must be specified as:
    • Single port: 80
    • Range: 1-1000
    • Multiple: 80,443,8080
    • Mixed: 1-1000,8080,9000-9100

  Valid port range: 1-65535

  Exit code: {} (Invalid input)",
                    range, reason, EXIT_INVALID_INPUT
                )
            }
            ConfigError::InvalidTimeout { value, reason } => {
                format!(
                    "Error: Invalid timeout '{}': {}

  Timeout must be a positive number (milliseconds).

  Examples:
    • --timeout 1000 (1 second)
    • --timeout 5000 (5 seconds)
    • --timeout 10000 (10 seconds)

  Exit code: {} (Invalid input)",
                    value, reason, EXIT_INVALID_INPUT
                )
            }
            ConfigError::InvalidConcurrency { value, reason } => {
                format!(
                    "Error: Invalid concurrency '{}': {}

  Concurrency must be a positive number (maximum concurrent connections).

  Recommended values:
    • Fast scan: 500
    • Normal scan: 100
    • Stealth scan: 10

  Exit code: {} (Invalid input)",
                    value, reason, EXIT_INVALID_INPUT
                )
            }
            ConfigError::MissingFile { path } => {
                format!(
                    "Error: File not found: {}

  The required file could not be found.

  Suggestions:
    • Check the file path is correct
    • Verify the file exists: ls -l {}
    • Use an absolute path if needed

  Exit code: {} (Invalid input)",
                    path, path, EXIT_INVALID_INPUT
                )
            }
            ConfigError::ParseError { file, error } => {
                format!(
                    "Error: Failed to parse '{}': {}

  The file could not be parsed.

  Suggestions:
    • Check the file syntax
    • Validate YAML/JSON format
    • Use --verbose for detailed error information

  Exit code: {} (Invalid input)",
                    file, error, EXIT_INVALID_INPUT
                )
            }
        }
    }
}

/// Fingerprinting errors
#[derive(Debug)]
pub enum FingerprintError {
    DatabaseLoadError { path: String, error: String },
    InvalidPattern { pattern: String, error: String },
    InvalidRule { rule_id: String, reason: String },
}

impl FingerprintError {
    fn exit_code(&self) -> i32 {
        EXIT_DATABASE_ERROR
    }

    pub fn display(&self) -> String {
        match self {
            FingerprintError::DatabaseLoadError { path, error } => {
                format!(
                    "Error: Failed to load fingerprint database from '{}': {}

  The fingerprint database could not be loaded.

  Suggestions:
    • Verify the file exists and is readable
    • Check YAML syntax: http://www.yamllint.com/
    • Use --fingerprint-db to specify a different database
    • Run without --fingerprint to skip fingerprinting

  Exit code: {} (Database error)",
                    path, error, EXIT_DATABASE_ERROR
                )
            }
            FingerprintError::InvalidPattern { pattern, error } => {
                format!(
                    "Error: Invalid regex pattern '{}': {}

  A fingerprint rule contains an invalid regular expression.

  Suggestions:
    • Fix the pattern in the fingerprint database
    • Test regex patterns at: https://regex101.com/
    • Use --fingerprint-db to load a different database

  Exit code: {} (Database error)",
                    pattern, error, EXIT_DATABASE_ERROR
                )
            }
            FingerprintError::InvalidRule { rule_id, reason } => {
                format!(
                    "Error: Invalid fingerprint rule '{}': {}

  The fingerprint rule is malformed.

  Suggestions:
    • Check the rule definition in the database
    • Verify all required fields are present
    • See documentation for rule schema

  Exit code: {} (Database error)",
                    rule_id, reason, EXIT_DATABASE_ERROR
                )
            }
        }
    }
}

/// IO errors
#[derive(Debug)]
pub enum IoError {
    PermissionDenied { path: String, operation: String },
    DiskSpace { path: String },
    Other { details: String },
}

impl IoError {
    fn exit_code(&self) -> i32 {
        EXIT_IO_ERROR
    }

    pub fn display(&self) -> String {
        match self {
            IoError::PermissionDenied { path, operation } => {
                format!(
                    "Error: Permission denied {} '{}'

  You don't have permission to perform this operation.

  Suggestions:
    • Check file permissions: ls -l {}
    • Try running with appropriate permissions
    • Choose a different output location

  Exit code: {} (IO error)",
                    operation, path, path, EXIT_IO_ERROR
                )
            }
            IoError::DiskSpace { path } => {
                format!(
                    "Error: Insufficient disk space at '{}'

  There is not enough disk space to complete the operation.

  Suggestions:
    • Check available disk space: df -h
    • Free up disk space
    • Choose a different output location

  Exit code: {} (IO error)",
                    path, EXIT_IO_ERROR
                )
            }
            IoError::Other { details } => {
                format!(
                    "Error: IO error: {}

  An unexpected I/O error occurred.

  Exit code: {} (IO error)",
                    details, EXIT_IO_ERROR
                )
            }
        }
    }
}

/// Convert std::io::Error to SpecterError
impl From<io::Error> for SpecterError {
    fn from(err: io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::PermissionDenied => SpecterError::Io(IoError::PermissionDenied {
                path: "<unknown>".to_string(),
                operation: "file operation".to_string(),
            }),
            io::ErrorKind::NotFound => SpecterError::Config(ConfigError::MissingFile {
                path: "<unknown>".to_string(),
            }),
            _ => SpecterError::Io(IoError::Other {
                details: err.to_string(),
            }),
        }
    }
}

/// Convert serde_json::Error to SpecterError
impl From<serde_json::Error> for SpecterError {
    fn from(err: serde_json::Error) -> Self {
        SpecterError::Io(IoError::Other {
            details: format!("JSON error: {}", err),
        })
    }
}

/// Convenience type alias for Result
pub type Result<T> = std::result::Result<T, SpecterError>;
