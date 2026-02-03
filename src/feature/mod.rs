pub mod http;
pub mod tls;
pub mod ssh;
pub mod ftp;
pub mod smtp;
pub mod pipeline;

pub use pipeline::FeatureExtractorRegistry;

use async_trait::async_trait;
use crate::probe::ProbeResponse;
use serde::{Deserialize, Serialize};

/// Represents extracted features from a probe response
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Features {
    /// Protocol that generated these features
    pub protocol: String,

    /// Whether extraction was successful
    pub success: bool,

    /// Extracted feature values
    pub data: FeatureData,
}

/// All possible feature types
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum FeatureData {
    Http(http::HttpFeatures),
    Tls(tls::TlsFeatures),
    Ssh(ssh::SshFeatures),
    Ftp(ftp::FtpFeatures),
    Smtp(smtp::SmtpFeatures),
    Generic(GenericFeatures),
}

/// Generic features for unknown protocols
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenericFeatures {
    pub raw_metadata: std::collections::HashMap<String, String>,
    pub raw_response: Option<String>,
}

/// Trait for extracting features from probe responses
#[async_trait]
pub trait Extractor: Send + Sync {
    /// Extract features from a probe response
    fn extract(&self, response: &ProbeResponse) -> Result<Features, ExtractionError>;

    /// Get the protocol this extractor handles
    fn protocol(&self) -> &str;
}

#[derive(Debug)]
pub enum ExtractionError {
    MissingRequiredField(String),
    InvalidFormat(String),
    ParsingError(String),
}

impl std::fmt::Display for ExtractionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExtractionError::MissingRequiredField(field) => {
                write!(f, "Missing required field: {}", field)
            }
            ExtractionError::InvalidFormat(msg) => {
                write!(f, "Invalid format: {}", msg)
            }
            ExtractionError::ParsingError(msg) => {
                write!(f, "Parsing error: {}", msg)
            }
        }
    }
}

impl std::error::Error for ExtractionError {}
