use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "specter")]
#[command(about = "Network Port & Service Fingerprinter", long_about = None)]
#[command(version = "0.1.0")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Scan a target for open ports
    Scan {
        /// Target IP address or domain
        target: String,

        /// Port range (e.g., 1-1000 or 80,443,8080)
        #[arg(long, short)]
        ports: String,

        /// Concurrent connections (default: 100)
        #[arg(long, short = 'c', default_value = "100")]
        concurrency: usize,

        /// Timeout per port in milliseconds (default: 100)
        #[arg(long, short = 't', default_value = "100")]
        timeout: u64,

        /// Enable protocol probes
        #[arg(long)]
        probes: bool,

        /// Probe timeout in milliseconds (default: 2000)
        #[arg(long, default_value = "2000")]
        probe_timeout: u64,

        /// Output as JSON
        #[arg(long, short)]
        json: bool,

        /// Enable feature extraction (requires --probes)
        #[arg(long, short = 'f', requires = "probes")]
        features: bool,

        /// Enable fingerprint matching (requires --features)
        #[arg(long, requires = "features")]
        fingerprint: bool,

        /// Minimum confidence threshold for fingerprints (0.0 - 1.0)
        #[arg(long, default_value = "0.5")]
        min_confidence: f64,

        /// Path to fingerprint database
        #[arg(long, default_value = "fingerprints.yaml")]
        fingerprint_db: String,
    },
}

/// Parse port range string into a vector of port numbers.
///
/// Supports two formats:
/// - Range: "1-1000" -> all ports from 1 to 1000
/// - Comma-separated: "80,443,8080" -> ports 80, 443, and 8080
pub fn parse_ports(input: &str) -> Result<Vec<u16>> {
    let mut ports = Vec::new();

    if input.contains('-') {
        // Range format: 1-1000
        let parts: Vec<&str> = input.split('-').collect();
        if parts.len() != 2 {
            return Err(anyhow!("Invalid port range format: {}", input));
        }

        let start: u16 = parts[0]
            .parse()
            .map_err(|_| anyhow!("Invalid start port: {}", parts[0]))?;
        let end: u16 = parts[1]
            .parse()
            .map_err(|_| anyhow!("Invalid end port: {}", parts[1]))?;

        if start > end {
            return Err(anyhow!(
                "Start port ({}) must be less than or equal to end port ({})",
                start,
                end
            ));
        }

        for port in start..=end {
            ports.push(port);
        }
    } else {
        // Comma-separated format: 80,443,8080
        for part in input.split(',') {
            let port: u16 = part
                .trim()
                .parse()
                .map_err(|_| anyhow!("Invalid port number: {}", part))?;
            ports.push(port);
        }
    }

    // Remove duplicates and sort
    ports.sort();
    ports.dedup();

    Ok(ports)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_range() {
        let ports = parse_ports("1-10").unwrap();
        assert_eq!(ports, vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    }

    #[test]
    fn test_parse_comma_separated() {
        let ports = parse_ports("80,443,8080").unwrap();
        assert_eq!(ports, vec![80, 443, 8080]);
    }

    #[test]
    fn test_parse_removes_duplicates() {
        let ports = parse_ports("80,80,443").unwrap();
        assert_eq!(ports, vec![80, 443]);
    }

    #[test]
    fn test_parse_invalid_range() {
        assert!(parse_ports("10-1").is_err());
    }

    #[test]
    fn test_parse_invalid_port() {
        assert!(parse_ports("abc").is_err());
    }
}
