mod cli;
mod scanner;
mod probe;
mod output;

use clap::Parser;
use cli::{Cli, parse_ports};
use probe::ProbeRegistry;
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
