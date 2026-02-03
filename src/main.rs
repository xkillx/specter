mod cli;
mod scanner;
mod probe;
mod feature;
mod output;

use clap::Parser;
use cli::{Cli, parse_ports};
use probe::ProbeRegistry;
use feature::FeatureExtractorRegistry;
use std::time::Duration;
use std::collections::HashMap;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        cli::Commands::Scan {
            target,
            ports,
            concurrency,
            timeout,
            probes: enable_probes,
            probe_timeout,
            json,
            features: enable_features,
        } => {
            // Parse port range
            let port_list = parse_ports(&ports)?;

            eprintln!("Scanning {} on {} ports (concurrency: {}, timeout: {}ms)...",
                     target, port_list.len(), concurrency, timeout);

            // Scan ports
            let start = std::time::Instant::now();
            let open_ports = scanner::scan_port_range_sorted(
                &target,
                port_list,
                concurrency,
                Duration::from_millis(timeout),
            )
            .await?;
            let elapsed = start.elapsed();

            if enable_probes {
                // Initialize probe registry
                let registry = ProbeRegistry::new();

                eprintln!("\nRunning protocol probes...");

                // Probe each open port and collect results
                let mut probe_results: HashMap<u16, Vec<Result<probe::ProbeResponse, probe::ProbeError>>> = HashMap::new();

                for port in &open_ports {
                    let results = registry.probe_port(
                        &target,
                        *port,
                        Duration::from_millis(probe_timeout),
                    ).await;

                    if !results.is_empty() {
                        probe_results.insert(*port, results);
                    }
                }

                if enable_features {
                    // Initialize feature extractor registry
                    let feature_registry = FeatureExtractorRegistry::new();

                    eprintln!("Extracting features...");

                    // Extract features from probe results
                    let mut feature_results: HashMap<u16, Vec<Result<feature::Features, feature::ExtractionError>>> = HashMap::new();

                    for (port, results) in &probe_results {
                        // Filter successful responses
                        let successful_responses: Vec<probe::ProbeResponse> = results
                            .iter()
                            .filter_map(|r| r.as_ref().ok())
                            .cloned()
                            .collect();

                        // Extract features
                        let features = feature_registry.extract_from_responses(&successful_responses);
                        feature_results.insert(*port, features);
                    }

                    // Output results
                    if json {
                        output::print_feature_results_json(&target, &feature_results)?;
                    } else {
                        for port in &open_ports {
                            if let Some(features) = feature_results.get(port) {
                                output::print_features(*port, features);
                            }
                        }

                        println!("\nFound {} open port(s) in {:.2}s",
                                 open_ports.len(), elapsed.as_secs_f64());
                    }
                } else {
                    // Output results
                    if json {
                        output::print_probe_results_json(&target, &probe_results)?;
                    } else {
                        for port in &open_ports {
                            if let Some(results) = probe_results.get(port) {
                                output::print_probe_results(*port, results);
                            }
                        }

                        println!("\nFound {} open port(s) in {:.2}s",
                                 open_ports.len(), elapsed.as_secs_f64());
                    }
                }
            } else {
                // Output just open ports
                if json {
                    println!("{}", serde_json::to_string_pretty(&open_ports)?);
                } else {
                    if open_ports.is_empty() {
                        println!("No open ports found.");
                    } else {
                        println!("Open ports: {}", open_ports.iter()
                                 .map(|p| p.to_string())
                                 .collect::<Vec<_>>()
                                 .join(", "));
                        println!("Found {} open port(s) in {:.2}s",
                                 open_ports.len(), elapsed.as_secs_f64());
                    }
                }
            }
        }
    }

    Ok(())
}
