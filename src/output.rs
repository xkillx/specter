use crate::probe::{ProbeError, ProbeResponse};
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
