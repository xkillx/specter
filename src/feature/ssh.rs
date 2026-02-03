use serde::{Deserialize, Serialize};

use super::{Extractor, Features, ExtractionError};
use crate::probe::ProbeResponse;

/// Extracted SSH features
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshFeatures {
    /// Full banner string
    pub banner_full: String,

    /// SSH protocol version (e.g., "2.0")
    pub protocol_version: String,

    /// Software version (e.g., "OpenSSH_8.9p1")
    pub software_version: String,

    /// Parsed software components
    pub software: SoftwareInfo,

    /// Comments/OS info (e.g., "Ubuntu-3ubuntu0.4")
    pub comments: Option<String>,

    /// Response time in milliseconds
    pub response_time_ms: Option<u64>,

    /// Whether SSH key exchange algorithms are advertised
    pub kex_algorithms: Option<Vec<String>>,

    /// Whether encryption ciphers are advertised
    pub encryption_ciphers: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SoftwareInfo {
    /// Software name (e.g., "OpenSSH")
    pub name: String,

    /// Major version
    pub major: Option<u32>,

    /// Minor version
    pub minor: Option<u32>,

    /// Patch level
    pub patch: Option<String>,

    /// Full version string
    pub version_string: String,
}

pub struct SshExtractor;

impl Extractor for SshExtractor {
    fn extract(&self, response: &ProbeResponse) -> Result<Features, ExtractionError> {
        let banner = response
            .metadata
            .get("banner")
            .ok_or_else(|| ExtractionError::MissingRequiredField("banner".to_string()))?
            .clone();

        // Parse SSH banner
        // Format: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4"
        let parts: Vec<&str> = banner.split_whitespace().collect();

        let protocol_version = parts
            .first()
            .and_then(|s| s.strip_prefix("SSH-"))
            .unwrap_or("2.0")
            .to_string();

        let software_version = parts.get(1).unwrap_or(&"").to_string();

        let comments = if parts.len() > 2 {
            Some(parts[2..].join(" "))
        } else {
            None
        };

        let software = parse_ssh_software(&software_version);

        // Extract response time
        let response_time_ms = response
            .metadata
            .get("banner_response_time_ms")
            .and_then(|s| s.parse().ok());

        let features = SshFeatures {
            banner_full: banner.clone(),
            protocol_version,
            software_version,
            software,
            comments,
            response_time_ms,
            kex_algorithms: None, // Would require additional SSH protocol exchange
            encryption_ciphers: None, // Would require additional SSH protocol exchange
        };

        Ok(Features {
            protocol: "SSH".to_string(),
            success: response.success,
            data: super::FeatureData::Ssh(features),
        })
    }

    fn protocol(&self) -> &str {
        "SSH"
    }
}

fn parse_ssh_software(version_str: &str) -> SoftwareInfo {
    // Parse "OpenSSH_8.9p1" or similar
    let name = version_str
        .split('_')
        .next()
        .unwrap_or("Unknown")
        .to_string();

    let version_part = version_str.split('_').nth(1).unwrap_or("");

    let mut major = None;
    let mut minor = None;
    let mut patch = None;

    if !version_part.is_empty() {
        let version_parts: Vec<&str> = version_part.split('.').collect();
        if version_parts.len() >= 2 {
            major = version_parts[0].parse().ok();
            minor = version_parts[1].parse().ok();
            patch = version_parts.get(2).map(|s| s.to_string());
        }
    }

    SoftwareInfo {
        name,
        major,
        minor,
        patch,
        version_string: version_str.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ssh_software_parsing() {
        let version_str = "OpenSSH_8.9p1";
        let software = parse_ssh_software(version_str);
        assert_eq!(software.name, "OpenSSH");
        assert_eq!(software.major, Some(8));
        assert_eq!(software.minor, Some(9));
        assert_eq!(software.patch, Some("p1".to_string()));
    }
}
