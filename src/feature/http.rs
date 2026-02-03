use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use super::{Extractor, Features, ExtractionError};
use crate::probe::ProbeResponse;

/// Extracted HTTP features
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpFeatures {
    /// HTTP status code (e.g., 200, 404, 500)
    pub status_code: Option<u16>,

    /// HTTP status message (e.g., "OK", "Not Found")
    pub status_message: Option<String>,

    /// HTTP version (e.g., "1.1", "2.0")
    pub http_version: Option<String>,

    /// Server header value (e.g., "nginx/1.18.0")
    pub server: Option<String>,

    /// Content-Type header
    pub content_type: Option<String>,

    /// All parsed headers
    pub headers: HashMap<String, String>,

    /// Response time in milliseconds
    pub response_time_ms: Option<u64>,

    /// Content length
    pub content_length: Option<u64>,

    /// Whether server supports HTTP/2
    pub supports_http2: bool,

    /// Technology stack hints
    pub technology: TechnologyHints,
}

/// Hints about the technology stack
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TechnologyHints {
    /// Likely web server software
    pub server_software: Option<String>,

    /// Programming language hints
    pub language: Option<String>,

    /// Framework hints
    pub framework: Option<String>,

    /// CDN detected
    pub cdn: Option<String>,

    /// WAF detected
    pub waf: Option<String>,
}

pub struct HttpExtractor;

impl Extractor for HttpExtractor {
    fn extract(&self, response: &ProbeResponse) -> Result<Features, ExtractionError> {
        let mut features = HttpFeatures {
            status_code: None,
            status_message: None,
            http_version: None,
            server: None,
            content_type: None,
            headers: HashMap::new(),
            response_time_ms: None,
            content_length: None,
            supports_http2: false,
            technology: TechnologyHints {
                server_software: None,
                language: None,
                framework: None,
                cdn: None,
                waf: None,
            },
        };

        // Parse response
        let response_str = String::from_utf8_lossy(&response.raw_data);

        // Extract status line
        if let Some(status_line) = response_str.lines().next() {
            if let Ok((version, code, message)) = parse_status_line(status_line) {
                features.http_version = Some(version);
                features.status_code = Some(code);
                features.status_message = Some(message);
            }
        }

        // Extract headers
        let mut in_headers = true;
        for line in response_str.lines() {
            if line.is_empty() {
                in_headers = false;
                continue;
            }

            if in_headers {
                if let Some((key, value)) = line.split_once(':') {
                    let key = key.trim().to_lowercase();
                    let value = value.trim().to_string();
                    features.headers.insert(key.clone(), value.clone());

                    match key.as_str() {
                        "server" => {
                            features.server = Some(value.clone());
                            features.technology.server_software = detect_server_software(&value);
                        }
                        "content-type" => {
                            features.content_type = Some(value.clone());
                            features.technology.language = detect_language_from_content_type(&value);
                        }
                        "content-length" => {
                            features.content_length = value.parse().ok();
                        }
                        _ => {}
                    }
                }
            }
        }

        // Extract timing
        if let Some(time_str) = response.metadata.get("response_time_ms") {
            features.response_time_ms = time_str.parse().ok();
        }

        // Detect CDN
        features.technology.cdn = detect_cdn(&features.headers);

        // Detect WAF
        features.technology.waf = detect_waf(&features.headers);

        Ok(Features {
            protocol: "HTTP".to_string(),
            success: true,
            data: super::FeatureData::Http(features),
        })
    }

    fn protocol(&self) -> &str {
        "HTTP"
    }
}

fn parse_status_line(line: &str) -> Result<(String, u16, String), ExtractionError> {
    // Format: "HTTP/1.1 200 OK"
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 3 {
        return Err(ExtractionError::InvalidFormat(
            "Invalid status line format".to_string(),
        ));
    }

    let version = parts[0]
        .strip_prefix("HTTP/")
        .ok_or_else(|| ExtractionError::InvalidFormat("Invalid HTTP version".to_string()))?
        .to_string();

    let status_code = parts[1]
        .parse()
        .map_err(|_| ExtractionError::ParsingError("Invalid status code".to_string()))?;

    let status_message = parts[2..].join(" ");

    Ok((version, status_code, status_message))
}

fn detect_server_software(server: &str) -> Option<String> {
    let server_lower = server.to_lowercase();

    if server_lower.contains("nginx") {
        Some("nginx".to_string())
    } else if server_lower.contains("apache") {
        Some("Apache".to_string())
    } else if server_lower.contains("iis") {
        Some("IIS".to_string())
    } else if server_lower.contains("cloudflare") {
        Some("Cloudflare".to_string())
    } else if server_lower.contains("gws") {
        Some("GWS (Google)".to_string())
    } else {
        Some(server.to_string())
    }
}

fn detect_language_from_content_type(content_type: &str) -> Option<String> {
    let ct = content_type.to_lowercase();

    if ct.contains("php") {
        Some("PHP".to_string())
    } else if ct.contains("asp") {
        Some("ASP.NET".to_string())
    } else if ct.contains("python") {
        Some("Python".to_string())
    } else if ct.contains("ruby") {
        Some("Ruby".to_string())
    } else {
        None
    }
}

fn detect_cdn(headers: &HashMap<String, String>) -> Option<String> {
    // Check common CDN headers
    if let Some(cf_ray) = headers.get("cf-ray") {
        Some(format!("Cloudflare (Ray ID: {})", cf_ray))
    } else if let Some(server) = headers.get("server") {
        if server.to_lowercase().contains("cloudflare") {
            Some("Cloudflare".to_string())
        } else if server.to_lowercase().contains("fastly") {
            Some("Fastly".to_string())
        } else if server.to_lowercase().contains("akamai") {
            Some("Akamai".to_string())
        } else {
            None
        }
    } else {
        None
    }
}

fn detect_waf(headers: &HashMap<String, String>) -> Option<String> {
    // Check common WAF signatures
    if headers.contains_key("x-amzn-requestid") {
        Some("AWS WAF".to_string())
    } else if let Some(server) = headers.get("server") {
        if server.contains("cloudflare-nginx") {
            Some("Cloudflare WAF".to_string())
        } else {
            None
        }
    } else if headers.contains_key("x-sucuri-id") {
        Some("Sucuri WAF".to_string())
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_status_line_parsing() {
        let line = "HTTP/1.1 200 OK";
        let (version, code, message) = parse_status_line(line).unwrap();
        assert_eq!(version, "1.1");
        assert_eq!(code, 200);
        assert_eq!(message, "OK");
    }

    #[test]
    fn test_server_detection() {
        assert_eq!(detect_server_software("nginx/1.18.0"), Some("nginx".to_string()));
        assert_eq!(detect_server_software("Apache/2.4.41"), Some("Apache".to_string()));
        assert_eq!(detect_server_software("cloudflare"), Some("Cloudflare".to_string()));
    }
}
