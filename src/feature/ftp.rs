use serde::{Deserialize, Serialize};

use super::{Extractor, Features, ExtractionError};
use crate::probe::ProbeResponse;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FtpFeatures {
    /// Full banner
    pub banner: String,

    /// Response code (e.g., 220)
    pub response_code: u16,

    /// Server software (e.g., "vsftpd 3.0.3")
    pub server_software: Option<String>,

    /// Response time in milliseconds
    pub response_time_ms: Option<u64>,
}

pub struct FtpExtractor;

impl Extractor for FtpExtractor {
    fn extract(&self, response: &ProbeResponse) -> Result<Features, ExtractionError> {
        let banner = response
            .metadata
            .get("banner")
            .ok_or_else(|| ExtractionError::MissingRequiredField("banner".to_string()))?
            .clone();

        let response_code = response
            .metadata
            .get("response_code")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);

        // Extract server software from banner
        // Format: "220 vsftpd 3.0.3" or "220 Welcome to FTP"
        let server_software = banner.split_whitespace().nth(1).map(|s| s.to_string());

        let response_time_ms = response
            .metadata
            .get("response_time_ms")
            .and_then(|s| s.parse().ok());

        let features = FtpFeatures {
            banner: banner.clone(),
            response_code,
            server_software,
            response_time_ms,
        };

        Ok(Features {
            protocol: "FTP".to_string(),
            success: response.success,
            data: super::FeatureData::Ftp(features),
        })
    }

    fn protocol(&self) -> &str {
        "FTP"
    }
}
