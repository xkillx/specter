pub mod database;
pub mod matcher;

pub use database::FingerprintDatabase;
pub use matcher::FingerprintMatcher;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A fingerprint rule for matching services
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FingerprintRule {
    /// Unique rule identifier
    pub id: String,

    /// Service name this rule identifies
    pub service: String,

    /// Rule description
    pub description: String,

    /// Matching conditions
    pub conditions: RuleConditions,

    /// Confidence weight (0.0 - 1.0)
    pub weight: f64,

    /// Protocol this rule applies to
    pub protocol: String,

    /// Minimum required matches for this rule to pass
    #[serde(default = "default_min_matches")]
    pub min_matches: usize,
}

fn default_min_matches() -> usize {
    1
}

/// Conditions that must be met for a rule to match
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RuleConditions {
    /// HTTP-specific conditions
    #[serde(default)]
    pub http: Option<HttpConditions>,

    /// TLS-specific conditions
    #[serde(default)]
    pub tls: Option<TlsConditions>,

    /// SSH-specific conditions
    #[serde(default)]
    pub ssh: Option<SshConditions>,

    /// FTP-specific conditions
    #[serde(default)]
    pub ftp: Option<FtpConditions>,

    /// SMTP-specific conditions
    #[serde(default)]
    pub smtp: Option<SmtpConditions>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HttpConditions {
    /// Regex pattern to match against Server header
    pub server_pattern: Option<String>,

    /// Exact server string
    pub server_exact: Option<String>,

    /// Expected status code
    pub status_code: Option<u16>,

    /// Headers that must be present
    pub required_headers: Option<Vec<String>>,

    /// Headers that must NOT be present
    pub forbidden_headers: Option<Vec<String>>,

    /// Header value patterns
    pub header_patterns: Option<HashMap<String, String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TlsConditions {
    /// Expected TLS version
    pub version: Option<String>,

    /// Cipher suite pattern
    pub cipher_pattern: Option<String>,

    /// Certificate subject CN pattern
    pub cert_cn_pattern: Option<String>,

    /// Certificate issuer pattern
    pub cert_issuer_pattern: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SshConditions {
    /// Software name pattern
    pub software_pattern: Option<String>,

    /// Version pattern
    pub version_pattern: Option<String>,

    /// Comment pattern
    pub comment_pattern: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FtpConditions {
    /// Server banner pattern
    pub banner_pattern: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SmtpConditions {
    /// Server type pattern
    pub server_type_pattern: Option<String>,

    /// Required extensions
    pub required_extensions: Option<Vec<String>>,
}

/// Result of fingerprint matching
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FingerprintMatch {
    /// Identified service name
    pub service: String,

    /// Detected version (if available)
    pub version: Option<String>,

    /// Confidence score (0.0 - 1.0)
    pub confidence: f64,

    /// Matched rules with details
    pub matched_rules: Vec<RuleMatch>,

    /// Total rules evaluated
    pub total_rules: usize,

    /// Known CVEs for this service/version
    pub cves: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMatch {
    /// Rule ID
    pub rule_id: String,

    /// Whether this rule matched
    pub matched: bool,

    /// Rule weight
    pub weight: f64,

    /// Match details for debugging
    pub details: Vec<String>,
}

/// Error types for fingerprinting
#[derive(Debug)]
pub enum FingerprintError {
    InvalidRule(String),
    InvalidPattern(String),
    DatabaseLoadError(String),
    MatchingError(String),
}

impl std::fmt::Display for FingerprintError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FingerprintError::InvalidRule(msg) => write!(f, "Invalid rule: {}", msg),
            FingerprintError::InvalidPattern(msg) => write!(f, "Invalid pattern: {}", msg),
            FingerprintError::DatabaseLoadError(msg) => write!(f, "Database load error: {}", msg),
            FingerprintError::MatchingError(msg) => write!(f, "Matching error: {}", msg),
        }
    }
}

impl std::error::Error for FingerprintError {}
