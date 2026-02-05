//! JSON output module with structured schema for automation and CI/CD

use crate::feature::Features;
use crate::fingerprint::FingerprintMatch;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Complete scan output in JSON format
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonOutput {
    pub target: TargetInfo,
    pub results: PortResults,
    pub summary: ScanSummary,
}

/// Target information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetInfo {
    pub host: String,
    pub ip: Option<String>,
    pub scan_time: DateTime<Utc>,
    pub scan_duration_ms: u64,
    pub ports_scanned: usize,
    pub open_ports: usize,
}

/// Results keyed by port number
pub type PortResults = HashMap<String, PortResult>;

/// Result for a single port
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortResult {
    pub port: u16,
    pub status: String,
    pub protocol: String,
    pub service_detection: Option<ServiceDetection>,
    pub features: FeaturesMap,
    pub vulnerabilities: Vec<Vulnerability>,
}

/// Service detection information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceDetection {
    pub service: String,
    pub version: Option<String>,
    pub confidence: f64,
    pub matched_rules: Vec<String>,
}

/// Features organized by protocol
pub type FeaturesMap = HashMap<String, serde_json::Value>;

/// Vulnerability information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Vulnerability {
    pub cve_id: String,
    pub severity: String,
    pub cvss_score: Option<f64>,
    pub description: Option<String>,
}

/// Scan summary
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub services_detected: Vec<String>,
    pub total_cves: usize,
    pub high_severity_cves: usize,
    pub medium_severity_cves: usize,
    pub low_severity_cves: usize,
}

impl JsonOutput {
    /// Create a new JSON output structure
    pub fn new(host: String, scan_duration_ms: u64) -> Self {
        Self {
            target: TargetInfo {
                host,
                ip: None,
                scan_time: Utc::now(),
                scan_duration_ms,
                ports_scanned: 0,
                open_ports: 0,
            },
            results: HashMap::new(),
            summary: ScanSummary {
                services_detected: Vec::new(),
                total_cves: 0,
                high_severity_cves: 0,
                medium_severity_cves: 0,
                low_severity_cves: 0,
            },
        }
    }

    /// Add a port result
    pub fn add_port_result(&mut self, port: u16, result: PortResult) {
        let port_key = port.to_string();

        // Update target stats
        self.target.ports_scanned += 1;
        if result.status == "open" {
            self.target.open_ports += 1;
        }

        // Track services
        if let Some(sd) = &result.service_detection {
            if !self.summary.services_detected.contains(&sd.service) {
                self.summary.services_detected.push(sd.service.clone());
            }
        }

        // Track CVEs
        for vuln in &result.vulnerabilities {
            self.summary.total_cves += 1;
            match vuln.severity.as_str() {
                "HIGH" | "CRITICAL" => self.summary.high_severity_cves += 1,
                "MEDIUM" => self.summary.medium_severity_cves += 1,
                "LOW" => self.summary.low_severity_cves += 1,
                _ => {}
            }
        }

        self.results.insert(port_key, result);
    }

    /// Set target IP address
    pub fn set_ip(&mut self, ip: String) {
        self.target.ip = Some(ip);
    }

    /// Serialize to JSON string
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Serialize to compact JSON string
    pub fn to_json_compact(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

impl PortResult {
    /// Create a new port result
    pub fn new(port: u16, status: &str) -> Self {
        Self {
            port,
            status: status.to_string(),
            protocol: "tcp".to_string(),
            service_detection: None,
            features: HashMap::new(),
            vulnerabilities: Vec::new(),
        }
    }

    /// Set service detection
    pub fn with_service_detection(mut self, detection: ServiceDetection) -> Self {
        self.service_detection = Some(detection);
        self
    }

    /// Add features from feature extraction
    pub fn add_features(&mut self, features: &[Features]) {
        for feature in features {
            let feature_value = match &feature.data {
                crate::feature::FeatureData::Http(http) => {
                    let mut map = serde_json::Map::new();

                    if let Some(server) = &http.server {
                        map.insert("server".to_string(), serde_json::json!(server));
                    }
                    if let Some(code) = http.status_code {
                        map.insert("status_code".to_string(), serde_json::json!(code));
                    }
                    if let Some(version) = &http.http_version {
                        map.insert("http_version".to_string(), serde_json::json!(version));
                    }

                    // Technology detection
                    let mut tech = serde_json::Map::new();
                    if let Some(cdn) = &http.technology.cdn {
                        tech.insert("cdn".to_string(), serde_json::json!(cdn));
                    }
                    if let Some(waf) = &http.technology.waf {
                        tech.insert("waf".to_string(), serde_json::json!(waf));
                    }
                    if let Some(software) = &http.technology.server_software {
                        tech.insert("server_software".to_string(), serde_json::json!(software));
                    }
                    if !tech.is_empty() {
                        map.insert("technology".to_string(), serde_json::Value::Object(tech));
                    }

                    // Headers
                    if !http.headers.is_empty() {
                        let headers: serde_json::Value = http.headers
                            .iter()
                            .map(|(k, v)| (k.clone(), serde_json::json!(v)))
                            .collect();
                        map.insert("headers".to_string(), headers);
                    }

                    serde_json::Value::Object(map)
                }
                crate::feature::FeatureData::Tls(tls) => {
                    let mut map = serde_json::Map::new();

                    if let Some(version) = &tls.tls_version {
                        map.insert("version".to_string(), serde_json::json!(version));
                    }
                    if let Some(cipher) = &tls.cipher_suite {
                        map.insert("cipher_suite".to_string(), serde_json::json!(cipher));
                    }

                    // Certificate info
                    if let Some(cert) = &tls.certificate {
                        let mut cert_map = serde_json::Map::new();
                        cert_map.insert("subject_cn".to_string(), serde_json::json!(cert.subject_cn));
                        cert_map.insert("issuer_cn".to_string(), serde_json::json!(cert.issuer_cn));
                        if let Some(issuer_org) = &cert.issuer_org {
                            cert_map.insert("issuer_org".to_string(), serde_json::json!(issuer_org));
                        }
                        cert_map.insert("valid".to_string(), serde_json::json!(tls.cert_valid));
                        map.insert("certificate".to_string(), serde_json::Value::Object(cert_map));
                    }

                    if let Some(time) = tls.handshake_time_ms {
                        map.insert("handshake_time_ms".to_string(), serde_json::json!(time));
                    }

                    serde_json::Value::Object(map)
                }
                crate::feature::FeatureData::Ssh(ssh) => {
                    let mut map = serde_json::Map::new();

                    map.insert("software".to_string(), serde_json::json!(ssh.software.name));
                    map.insert("version".to_string(), serde_json::json!(ssh.software.version_string));

                    if ssh.software.major.is_some() || ssh.software.minor.is_some() {
                        map.insert("major".to_string(), serde_json::json!(ssh.software.major.unwrap_or(0)));
                        map.insert("minor".to_string(), serde_json::json!(ssh.software.minor.unwrap_or(0)));
                    }

                    if let Some(comments) = &ssh.comments {
                        map.insert("comments".to_string(), serde_json::json!(comments));
                    }

                    serde_json::Value::Object(map)
                }
                crate::feature::FeatureData::Ftp(ftp) => {
                    let mut map = serde_json::Map::new();

                    map.insert("banner".to_string(), serde_json::json!(ftp.banner));
                    map.insert("response_code".to_string(), serde_json::json!(ftp.response_code));

                    if let Some(software) = &ftp.server_software {
                        map.insert("server".to_string(), serde_json::json!(software));
                    }

                    serde_json::Value::Object(map)
                }
                crate::feature::FeatureData::Smtp(smtp) => {
                    let mut map = serde_json::Map::new();

                    if let Some(server_type) = &smtp.server_type {
                        map.insert("server_type".to_string(), serde_json::json!(server_type));
                    }

                    if !smtp.extensions.is_empty() {
                        map.insert("extensions".to_string(), serde_json::json!(smtp.extensions));
                    }

                    if let Some(server_name) = &smtp.server_name {
                        map.insert("server_name".to_string(), serde_json::json!(server_name));
                    }

                    serde_json::Value::Object(map)
                }
                crate::feature::FeatureData::Generic(gen) => {
                    let mut map = serde_json::Map::new();

                    // Include raw metadata
                    for (key, value) in &gen.raw_metadata {
                        map.insert(key.clone(), serde_json::json!(value));
                    }

                    // Include raw response if available
                    if let Some(response) = &gen.raw_response {
                        map.insert("raw_response".to_string(), serde_json::json!(response));
                    }

                    serde_json::Value::Object(map)
                }
            };

            self.features.insert(feature.protocol.to_lowercase(), feature_value);
        }
    }

    /// Set service detection from fingerprint match
    pub fn set_fingerprint(&mut self, match_result: &FingerprintMatch) {
        let detection = ServiceDetection {
            service: match_result.service.clone(),
            version: match_result.version.clone(),
            confidence: match_result.confidence,
            matched_rules: match_result.matched_rules
                .iter()
                .filter(|r| r.matched)
                .map(|r| r.rule_id.clone())
                .collect(),
        };

        self.service_detection = Some(detection);

        // Add vulnerabilities from CVEs
        for cve_id in &match_result.cves {
            let severity = classify_cve_severity(cve_id);
            self.vulnerabilities.push(Vulnerability {
                cve_id: cve_id.clone(),
                severity,
                cvss_score: None,
                description: None,
            });
        }
    }
}

/// Classify CVE severity (simplified version)
fn classify_cve_severity(_cve_id: &str) -> String {
    // In a real implementation, this would query a CVE database
    // For now, default to HIGH for known CVEs
    "HIGH".to_string()
}

impl ServiceDetection {
    /// Create service detection from fingerprint match
    pub fn from_fingerprint(match_result: &FingerprintMatch) -> Self {
        Self {
            service: match_result.service.clone(),
            version: match_result.version.clone(),
            confidence: match_result.confidence,
            matched_rules: match_result.matched_rules
                .iter()
                .filter(|r| r.matched)
                .map(|r| r.rule_id.clone())
                .collect(),
        }
    }
}

/// Write JSON output to a file
pub fn write_json_file(
    path: &std::path::Path,
    output: &JsonOutput,
    pretty: bool,
) -> anyhow::Result<()> {
    let json = if pretty {
        output.to_json()?
    } else {
        output.to_json_compact()?
    };

    std::fs::write(path, json)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_json_output_creation() {
        let output = JsonOutput::new("example.com".to_string(), 1000);

        assert_eq!(output.target.host, "example.com");
        assert_eq!(output.target.ports_scanned, 0);
        assert_eq!(output.results.len(), 0);
    }

    #[test]
    fn test_port_result() {
        let result = PortResult::new(443, "open");

        assert_eq!(result.port, 443);
        assert_eq!(result.status, "open");
        assert_eq!(result.protocol, "tcp");
    }

    #[test]
    fn test_json_serialization() {
        let output = JsonOutput::new("example.com".to_string(), 1000);
        let json = output.to_json();

        assert!(json.is_ok());
        assert!(json.unwrap().contains("example.com"));
    }
}
