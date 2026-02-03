use crate::probe::{ProbeError, ProbeResponse};
use crate::feature::{ExtractionError, Features};
use std::collections::HashMap;

/// Print probe results in a human-readable format
pub fn print_probe_results(port: u16, responses: &[Result<ProbeResponse, ProbeError>]) {
    for response in responses {
        match response {
            Ok(r) => {
                print!("Port {} → {} ", port, r.protocol);

                // Print the most relevant metadata
                if let Some(banner) = r.metadata.get("banner") {
                    println!("{}", banner);
                } else if let Some(status_line) = r.metadata.get("status_line") {
                    println!("{}", status_line);
                } else if let Some(server) = r.metadata.get("server") {
                    println!("Server: {}", server);
                } else if r.protocol == "TLS" {
                    println!("handshake complete");
                } else {
                    println!("response received");
                }

                // Print additional interesting metadata
                if let Some(version) = r.metadata.get("software_version") {
                    println!("  └─ Version: {}", version);
                }
                if let Some(server_name) = r.metadata.get("server_name") {
                    println!("  └─ Server: {}", server_name);
                }
                if let Some(server_type) = r.metadata.get("server_type") {
                    println!("  └─ Type: {}", server_type);
                }
            }
            Err(_) => {
                // Silently skip failed probes
            }
        }
    }
}

/// Print probe results as JSON
pub fn print_probe_results_json(
    _target: &str,
    results: &HashMap<u16, Vec<Result<ProbeResponse, ProbeError>>>,
) -> Result<(), serde_json::Error> {
    let mut output: serde_json::Value = serde_json::json!({});

    for (port, responses) in results {
        let port_str = port.to_string();
        let mut port_data: serde_json::Value = serde_json::json!([]);

        for response in responses {
            match response {
                Ok(r) => {
                    let response_data = serde_json::json!({
                        "protocol": r.protocol,
                        "success": r.success,
                        "metadata": r.metadata,
                    });

                    if let Some(arr) = port_data.as_array_mut() {
                        arr.push(response_data);
                    }
                }
                Err(_) => {
                    // Skip failed probes in JSON output
                }
            }
        }

        output[port_str] = port_data;
    }

    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}

/// Print feature extraction results in a human-readable format
pub fn print_features(port: u16, features: &[Result<Features, ExtractionError>]) {
    println!("\n--- Port {} ---", port);

    for feature_result in features {
        match feature_result {
            Ok(feature) => {
                println!("  [{}] {}", feature.protocol,
                    if feature.success { "✓" } else { "✗" });

                match &feature.data {
                    crate::feature::FeatureData::Http(http) => {
                        if let Some(server) = &http.server {
                            println!("    Server: {}", server);
                        }
                        if let Some(code) = http.status_code {
                            println!("    Status: {}", code);
                        }
                        if let Some(version) = &http.http_version {
                            println!("    HTTP Version: {}", version);
                        }
                        if let Some(cdn) = &http.technology.cdn {
                            println!("    CDN: {}", cdn);
                        }
                        if let Some(waf) = &http.technology.waf {
                            println!("    WAF: {}", waf);
                        }
                        if let Some(software) = &http.technology.server_software {
                            println!("    Software: {}", software);
                        }
                    }
                    crate::feature::FeatureData::Ssh(ssh) => {
                        println!("    Software: {}", ssh.software_version);
                        if let Some(comments) = &ssh.comments {
                            println!("    Info: {}", comments);
                        }
                        if ssh.software.major.is_some() || ssh.software.minor.is_some() {
                            println!("    Version: {}.{}",
                                ssh.software.major.unwrap_or(0),
                                ssh.software.minor.unwrap_or(0));
                        }
                    }
                    crate::feature::FeatureData::Tls(tls) => {
                        if let Some(version) = &tls.tls_version {
                            println!("    Version: {}", version);
                        }
                        if let Some(cipher) = &tls.cipher_suite {
                            println!("    Cipher: {}", cipher);
                        }
                        if tls.cert_valid {
                            println!("    Certificate: Valid");
                        }
                        if let Some(time) = tls.handshake_time_ms {
                            println!("    Handshake Time: {}ms", time);
                        }
                    }
                    crate::feature::FeatureData::Ftp(ftp) => {
                        if let Some(software) = &ftp.server_software {
                            println!("    Server: {}", software);
                        }
                        println!("    Banner: {}", ftp.banner);
                    }
                    crate::feature::FeatureData::Smtp(smtp) => {
                        if let Some(server) = &smtp.server_type {
                            println!("    Type: {}", server);
                        }
                        if !smtp.extensions.is_empty() {
                            println!("    Extensions: {}", smtp.extensions.join(", "));
                        }
                        if let Some(server_name) = &smtp.server_name {
                            println!("    Server: {}", server_name);
                        }
                    }
                    _ => {}
                }
            }
            Err(_e) => {
                // Silently skip failed extractions
            }
        }
    }
}

/// Print feature extraction results as JSON
pub fn print_feature_results_json(
    _target: &str,
    results: &HashMap<u16, Vec<Result<Features, ExtractionError>>>,
) -> Result<(), serde_json::Error> {
    let mut output: serde_json::Value = serde_json::json!({});

    for (port, features) in results {
        let port_str = port.to_string();
        let mut port_data: serde_json::Value = serde_json::json!([]);

        for feature_result in features {
            match feature_result {
                Ok(feature) => {
                    let feature_data = serde_json::to_value(feature)?;
                    if let Some(arr) = port_data.as_array_mut() {
                        arr.push(feature_data);
                    }
                }
                Err(_) => {
                    // Skip failed extractions in JSON output
                }
            }
        }

        output[port_str] = port_data;
    }

    println!("{}", serde_json::to_string_pretty(&output)?);
    Ok(())
}
