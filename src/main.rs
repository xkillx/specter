mod cli;
mod scanner;

use clap::Parser;
use cli::{Cli, parse_ports};
use std::time::Duration;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        cli::Commands::Scan {
            target,
            ports,
            concurrency,
            timeout,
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

            // Output results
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

    Ok(())
}
