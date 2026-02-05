use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "specter")]
#[command(about = "Network Port & Service Fingerprinter", long_about = None)]
#[command(version = "0.1.0")]
#[command(propagate_version = true)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,

    /// Verbose mode (-v for info, -vv for debug)
    #[arg(long, short, action = clap::ArgAction::Count)]
    pub verbose: u8,

    /// Quiet mode (minimal output)
    #[arg(long, short)]
    pub quiet: bool,

    /// Config file path (default: ~/.config/specter/specter.yaml)
    #[arg(long)]
    pub config: Option<PathBuf>,

    /// Disable colored output
    #[arg(long)]
    pub no_color: bool,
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

        /// Output compact JSON (single line)
        #[arg(long, requires = "json")]
        json_compact: bool,

        /// Write JSON output to file
        #[arg(long, requires = "json")]
        json_output: Option<PathBuf>,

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

        /// Use preset scan profile
        #[arg(long, value_enum)]
        profile: Option<ScanProfile>,
    },

    /// Show version information
    Version {
        /// Show detailed version information
        #[arg(long)]
        verbose: bool,
    },
}

/// Scan profile presets
#[derive(Clone, Debug, ValueEnum)]
pub enum ScanProfile {
    /// Fast scan: common ports only (22, 80, 443, 8080)
    Fast,

    /// Full scan: all ports with full fingerprinting
    Full,

    /// Stealth scan: slow with delays to avoid detection
    Stealth,
}

impl ScanProfile {
    /// Get default ports for this profile
    pub fn ports(&self) -> &'static str {
        match self {
            ScanProfile::Fast => "22,80,443,8080",
            ScanProfile::Full => "1-65535",
            ScanProfile::Stealth => "1-1000",
        }
    }

    /// Get default concurrency for this profile
    pub fn concurrency(&self) -> usize {
        match self {
            ScanProfile::Fast => 200,
            ScanProfile::Full => 100,
            ScanProfile::Stealth => 10,
        }
    }

    /// Get default timeout for this profile
    pub fn timeout(&self) -> u64 {
        match self {
            ScanProfile::Fast => 500,
            ScanProfile::Full => 1000,
            ScanProfile::Stealth => 3000,
        }
    }

    /// Get default probe timeout for this profile
    pub fn probe_timeout(&self) -> u64 {
        match self {
            ScanProfile::Fast => 1000,
            ScanProfile::Full => 2000,
            ScanProfile::Stealth => 5000,
        }
    }

    /// Get whether probes are enabled by default
    pub fn probes(&self) -> bool {
        match self {
            ScanProfile::Fast => true,
            ScanProfile::Full => true,
            ScanProfile::Stealth => true,
        }
    }

    /// Get whether features are enabled by default
    pub fn features(&self) -> bool {
        match self {
            ScanProfile::Fast => true,
            ScanProfile::Full => true,
            ScanProfile::Stealth => true,
        }
    }

    /// Get whether fingerprinting is enabled by default
    pub fn fingerprint(&self) -> bool {
        match self {
            ScanProfile::Fast => true,
            ScanProfile::Full => true,
            ScanProfile::Stealth => true,
        }
    }
}

/// Parse port range string into a vector of port numbers.
///
/// Supports multiple formats:
/// - Single port: "80" -> port 80
/// - Range: "1-1000" -> all ports from 1 to 1000
/// - Comma-separated: "80,443,8080" -> ports 80, 443, and 8080
/// - Mixed: "1-100,443,8080-9000" -> combined ports
pub fn parse_ports(input: &str) -> Result<Vec<u16>> {
    let mut ports = Vec::new();

    for part in input.split(',') {
        let part = part.trim();

        if part.contains('-') {
            // Range format: 1-1000
            let range_parts: Vec<&str> = part.split('-').collect();
            if range_parts.len() != 2 {
                return Err(anyhow!("Invalid port range format: {}", part));
            }

            let start: u16 = range_parts[0]
                .parse()
                .map_err(|_| anyhow!("Invalid start port: {}", range_parts[0]))?;
            let end: u16 = range_parts[1]
                .parse()
                .map_err(|_| anyhow!("Invalid end port: {}", range_parts[1]))?;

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
            // Single port
            let port: u16 = part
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
