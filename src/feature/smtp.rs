use serde::{Deserialize, Serialize};

use super::{Extractor, Features, ExtractionError};
use crate::probe::ProbeResponse;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmtpFeatures {
    /// Greeting banner
    pub banner: String,

    /// Response code (e.g., 220)
    pub response_code: u16,

    /// Server name from banner
    pub server_name: Option<String>,

    /// Server type (e.g., "ESMTP", "Postfix")
    pub server_type: Option<String>,

    /// EHLO response
    pub ehlo_response: Option<String>,

    /// Response time in milliseconds
    pub response_time_ms: Option<u64>,

    /// Supported ESMTP extensions
    pub extensions: Vec<String>,
}

pub struct SmtpExtractor;

impl Extractor for SmtpExtractor {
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

        let server_name = response.metadata.get("server_name").cloned();
        let server_type = response.metadata.get("server_type").cloned();
        let ehlo_response = response.metadata.get("ehlo_response").cloned();

        let response_time_ms = response
            .metadata
            .get("response_time_ms")
            .and_then(|s| s.parse().ok());

        // Parse extensions from EHLO response
        let extensions = if let Some(ehlo) = &ehlo_response {
            ehlo.lines()
                .skip(1) // Skip the first line (status line)
                .filter_map(|line| line.split_whitespace().next().map(|s| s.to_string()))
                .collect()
        } else {
            Vec::new()
        };

        let features = SmtpFeatures {
            banner: banner.clone(),
            response_code,
            server_name,
            server_type,
            ehlo_response,
            response_time_ms,
            extensions,
        };

        Ok(Features {
            protocol: "SMTP".to_string(),
            success: response.success,
            data: super::FeatureData::Smtp(features),
        })
    }

    fn protocol(&self) -> &str {
        "SMTP"
    }
}
