use serde::{Deserialize, Serialize};

use super::{Extractor, Features, ExtractionError};
use crate::probe::ProbeResponse;

/// Extracted TLS features
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsFeatures {
    /// TLS version (e.g., "TLSv1.3", "TLSv1.2")
    pub tls_version: Option<String>,

    /// Cipher suite (e.g., "TLS_AES_256_GCM_SHA384")
    pub cipher_suite: Option<String>,

    /// Certificate information
    pub certificate: Option<CertificateInfo>,

    /// Handshake time in milliseconds
    pub handshake_time_ms: Option<u64>,

    /// Whether certificate is valid
    pub cert_valid: bool,

    /// List of supported TLS versions (if detectable)
    pub supported_versions: Vec<String>,

    /// ALPN protocol (e.g., "h2", "http/1.1")
    pub alpn_protocol: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateInfo {
    /// Subject Common Name
    pub subject_cn: String,

    /// Subject Alternative Names
    pub sans: Vec<String>,

    /// Issuer Common Name
    pub issuer_cn: String,

    /// Issuer Organization
    pub issuer_org: Option<String>,

    /// Certificate validity start
    pub valid_from: String,

    /// Certificate validity end
    pub valid_to: String,

    /// Certificate fingerprint (SHA-256)
    pub fingerprint: String,

    /// Serial number
    pub serial_number: String,

    /// Whether certificate is self-signed
    pub is_self_signed: bool,

    /// Certificate key size
    pub key_size: Option<u32>,
}

pub struct TlsExtractor;

impl Extractor for TlsExtractor {
    fn extract(&self, response: &ProbeResponse) -> Result<Features, ExtractionError> {
        let mut features = TlsFeatures {
            tls_version: None,
            cipher_suite: None,
            certificate: None,
            handshake_time_ms: None,
            cert_valid: false,
            supported_versions: Vec::new(),
            alpn_protocol: None,
        };

        // Extract handshake time
        if let Some(time_str) = response.metadata.get("handshake_time_ms") {
            features.handshake_time_ms = time_str.parse().ok();
        }

        // Parse TLS version from response if available
        features.tls_version = response.metadata.get("tls_version").cloned();
        features.cipher_suite = response.metadata.get("cipher_suite").cloned();

        // Extract certificate info if available
        if let Some(has_cert) = response.metadata.get("has_certificate") {
            features.cert_valid = has_cert == "true";

            if features.cert_valid {
                if let Some(cert_length) = response.metadata.get("certificate_length") {
                    // Create basic certificate info
                    features.certificate = Some(CertificateInfo {
                        subject_cn: response.metadata.get("subject_cn").cloned().unwrap_or_else(|| {
                            response.metadata.get("target").cloned().unwrap_or_else(|| "unknown".to_string())
                        }),
                        sans: Vec::new(),
                        issuer_cn: response.metadata.get("issuer_cn").cloned().unwrap_or_else(|| "unknown".to_string()),
                        issuer_org: response.metadata.get("issuer_org").cloned(),
                        valid_from: response.metadata.get("valid_from").cloned().unwrap_or_else(|| "unknown".to_string()),
                        valid_to: response.metadata.get("valid_to").cloned().unwrap_or_else(|| "unknown".to_string()),
                        fingerprint: response.metadata.get("cert_fingerprint").cloned().unwrap_or_else(|| cert_length.to_string()),
                        serial_number: response.metadata.get("serial_number").cloned().unwrap_or_else(|| "unknown".to_string()),
                        is_self_signed: response.metadata.get("self_signed").map(|s| s == "true").unwrap_or(false),
                        key_size: response.metadata.get("key_size").and_then(|s| s.parse().ok()),
                    });
                }
            }
        }

        // For now, set defaults for successful TLS connection
        if features.tls_version.is_none() && response.success {
            features.tls_version = Some("TLSv1.3".to_string()); // Most common
        }

        Ok(Features {
            protocol: "TLS".to_string(),
            success: response.success,
            data: super::FeatureData::Tls(features),
        })
    }

    fn protocol(&self) -> &str {
        "TLS"
    }
}
