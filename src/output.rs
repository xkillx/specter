//! Enhanced output module with colored terminal output, progress bars, and structured formatting

use crate::feature::Features;
use crate::fingerprint::FingerprintMatch;
use colored::{Colorize, Colorize as _};
use indicatif::{ProgressBar, ProgressDrawTarget, ProgressStyle};
use std::time::Duration;

/// Verbosity level for output
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verbosity {
    Quiet = 0,
    Normal = 1,
    Verbose = 2,
    Debug = 3,
}

impl Verbosity {
    pub fn from_levels(verbose: u8, quiet: bool) -> Self {
        if quiet {
            Verbosity::Quiet
        } else {
            match verbose {
                0 => Verbosity::Normal,
                1 => Verbosity::Verbose,
                _ => Verbosity::Debug,
            }
        }
    }
}

/// Output manager for handling colored and formatted output
pub struct OutputManager {
    verbosity: Verbosity,
    colored: bool,
    progress_enabled: bool,
}

impl OutputManager {
    pub fn new(verbosity: Verbosity, colored: bool, progress_enabled: bool) -> Self {
        Self {
            verbosity,
            colored,
            progress_enabled,
        }
    }

    /// Get the current verbosity level
    pub fn verbosity(&self) -> Verbosity {
        self.verbosity
    }

    /// Print a message if verbosity level is sufficient
    pub fn print(&self, level: Verbosity, msg: &str) {
        if self.verbosity >= level {
            println!("{}", msg);
        }
    }

    /// Print info message (blue)
    pub fn info(&self, msg: &str) {
        if self.verbosity >= Verbosity::Normal {
            let msg = if self.colored {
                msg.bright_cyan()
            } else {
                msg.normal()
            };
            println!("{}", msg);
        }
    }

    /// Print success message (green)
    pub fn success(&self, msg: &str) {
        if self.verbosity >= Verbosity::Normal {
            let msg = if self.colored {
                msg.green()
            } else {
                msg.normal()
            };
            println!("{}", msg);
        }
    }

    /// Print warning message (yellow)
    pub fn warning(&self, msg: &str) {
        if self.verbosity >= Verbosity::Normal {
            let msg = if self.colored {
                msg.yellow()
            } else {
                msg.normal()
            };
            println!("Warning: {}", msg);
        }
    }

    /// Print error message (red)
    pub fn error(&self, msg: &str) {
        let msg = if self.colored {
            msg.red()
        } else {
            msg.normal()
        };
        eprintln!("Error: {}", msg);
    }

    /// Print debug message
    pub fn debug(&self, msg: &str) {
        if self.verbosity >= Verbosity::Debug {
            let msg = if self.colored {
                msg.dimmed()
            } else {
                msg.normal()
            };
            eprintln!("DEBUG: {}", msg);
        }
    }

    /// Create a progress bar
    pub fn progress_bar(&self, length: u64) -> ProgressBar {
        if !self.progress_enabled || self.verbosity <= Verbosity::Quiet {
            return ProgressBar::hidden();
        }

        let bar = ProgressBar::new(length);
        bar.set_draw_target(ProgressDrawTarget::stderr());

        bar.set_style(
            ProgressStyle::default_bar()
                .template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} ({eta})")
                .unwrap()
                .progress_chars("##-")
        );

        bar
    }

    /// Create a spinner for operations without known length
    pub fn spinner(&self, message: &str) -> ProgressBar {
        if !self.progress_enabled || self.verbosity <= Verbosity::Quiet {
            return ProgressBar::hidden();
        }

        let spinner = ProgressBar::new_spinner();
        spinner.set_draw_target(ProgressDrawTarget::stderr());
        spinner.enable_steady_tick(Duration::from_millis(100));

        let style = ProgressStyle::default_spinner()
            .template("{spinner:.green} {msg}")
            .unwrap();

        spinner.set_style(style);
        spinner.set_message(message.to_string());

        spinner
    }
}

/// Scan statistics
#[derive(Debug, Clone, Default)]
pub struct ScanStats {
    pub ports_scanned: usize,
    pub open_ports: usize,
    pub services_identified: usize,
    pub total_cves: usize,
    pub scan_duration: Duration,
    pub scanning_time: Duration,
    pub probing_time: Option<Duration>,
    pub feature_time: Option<Duration>,
    pub fingerprint_time: Option<Duration>,
}

impl ScanStats {
    /// Calculate throughput in ports per second
    pub fn throughput(&self) -> f64 {
        let secs = self.scan_duration.as_secs_f64();
        if secs > 0.0 {
            self.ports_scanned as f64 / secs
        } else {
            0.0
        }
    }

    /// Format a friendly summary
    pub fn summary(&self) -> String {
        format!(
            "Summary:\n  Ports scanned: {}\n  Open ports: {}\n  Services identified: {}\n  Total time: {:.2}s\n  Throughput: {:.0} ports/sec",
            self.ports_scanned,
            self.open_ports,
            self.services_identified,
            self.scan_duration.as_secs_f64(),
            self.throughput()
        )
    }
}

/// Print scan header with target info
pub fn print_header(manager: &OutputManager, target: &str, port_count: usize) {
    if manager.verbosity <= Verbosity::Quiet {
        return;
    }

    let header = format!(
        "{}",
        format!(
            "\n{} Specter Scanner {}\n{}",
            "═".repeat(40),
            "═".repeat(40),
            format!("Target: {}", target.bright_blue())
        )
    );

    manager.print(Verbosity::Normal, &header);
    manager.print(
        Verbosity::Verbose,
        &format!("  Ports to scan: {}", port_count),
    );
}

/// Print port scan progress
pub fn print_scan_progress(manager: &OutputManager, port: u16, status: &str) {
    manager.debug(&format!("Port {}: {}", port, status));
}

/// Print open port
pub fn print_open_port(manager: &OutputManager, port: u16) {
    if manager.verbosity >= Verbosity::Normal {
        let msg = if manager.colored {
            format!("  {} Port {} is open", "✓".green(), port.to_string().green())
        } else {
            format!("  [*] Port {} is open", port)
        };
        println!("{}", msg);
    }
}

/// Print no open ports message
pub fn print_no_open_ports(manager: &OutputManager, target: &str) {
    manager.warning(&format!("No open ports found on {}", target));
}

/// Print fingerprint match result with enhanced formatting
pub fn print_fingerprint(
    manager: &OutputManager,
    port: u16,
    match_result: &FingerprintMatch,
    features: &[Features],
) {
    if manager.verbosity <= Verbosity::Quiet {
        // In quiet mode, just print service info
        println!(
            "{}:{}",
            port,
            match_result.service
        );
        return;
    }

    let box_top = "┌─────────────────────────────────────────────┐";
    let box_sep = "├─────────────────────────────────────────────┤";
    let box_btm = "└─────────────────────────────────────────────┘";

    println!("\n{}", box_top.dimmed());
    println!("│ Port {} {:─>34}│",
        format!("{}/TCP", port).bright_cyan(),
        ""
    );
    println!("{}", box_sep.dimmed());

    // Service identification
    let version_str = match_result.version.as_ref()
        .map(|v| v.as_str())
        .unwrap_or("");

    println!("│ Service: {} {} {:─>23}│",
        match_result.service.bright_green(),
        version_str.bright_white(),
        ""
    );

    // Confidence bar
    let confidence_percent = (match_result.confidence * 100.0) as u32;
    let filled = (confidence_percent / 10) as usize;
    let empty = 10 - filled;

    let confidence_color = if confidence_percent >= 90 {
        "█".green()
    } else if confidence_percent >= 70 {
        "█".bright_yellow()
    } else if confidence_percent >= 50 {
        "█".bright_yellow()
    } else {
        "█".red()
    };

    let confidence_bar = format!(
        "{}{}",
        "█".repeat(filled),
        "░".repeat(empty)
    );

    println!("│ Confidence: {}% {} {:─>20}│",
        confidence_percent.to_string().bright_white(),
        if manager.colored {
            confidence_bar.to_string()
        } else {
            confidence_bar
        },
        ""
    );

    println!("{}", box_sep.dimmed());

    // Evidence section
    println!("│ Evidence: {:─>38}│", "");

    for rule in &match_result.matched_rules {
        if rule.matched {
            println!("│   {} [{}] (weight: {:.1}) {:─>15}│",
                "✓".green(),
                rule.rule_id.bright_cyan(),
                rule.weight,
                ""
            );
        }
    }

    println!("{}", box_sep.dimmed());

    // CVE warnings
    if !match_result.cves.is_empty() {
        println!("│ ⚠ Known CVEs: {:─>33}│", "");
        for cve in &match_result.cves {
            println!("│   • {} {:─>34}│", cve.bright_red(), "");
        }
        println!("{}", box_sep.dimmed());
    }

    // Feature summary (only in verbose mode)
    if manager.verbosity >= Verbosity::Verbose {
        println!("│ Features: {:─>37}│", "");

        for feature in features {
            println!("│   [{}] {:─>35}│", feature.protocol.bright_cyan(), "");

            match &feature.data {
                crate::feature::FeatureData::Http(http) => {
                    if let Some(server) = &http.server {
                        println!("│     Server: {} {:─>29}│", server, "");
                    }
                    if let Some(code) = http.status_code {
                        println!("│     Status: {} {:─>30}│", code.to_string().bright_white(), "");
                    }
                }
                crate::feature::FeatureData::Ssh(ssh) => {
                    println!("│     Software: {} {:─>28}│", ssh.software_version, "");
                }
                crate::feature::FeatureData::Tls(tls) => {
                    if let Some(version) = &tls.tls_version {
                        println!("│     TLS: {} {:─>33}│", version, "");
                    }
                    if let Some(cipher) = &tls.cipher_suite {
                        println!("│     Cipher: {} {:─>31}│", cipher, "");
                    }
                }
                _ => {}
            }
        }
        println!("{}", box_sep.dimmed());
    }

    println!("{}", box_btm.dimmed());
}

/// Print scan summary statistics
pub fn print_summary(manager: &OutputManager, stats: &ScanStats, target: &str) {
    if manager.verbosity <= Verbosity::Quiet {
        return;
    }

    println!();
    let summary = stats.summary();
    if manager.colored {
        println!("{}", summary.bright_white());
    } else {
        println!("{}", summary);
    }

    // Print timing breakdown in verbose mode
    if manager.verbosity >= Verbosity::Verbose {
        println!("\nTiming breakdown:");
        println!("  Scanning: {:.2}s", stats.scanning_time.as_secs_f64());

        if let Some(pt) = stats.probing_time {
            println!("  Probing: {:.2}s", pt.as_secs_f64());
        }
        if let Some(ft) = stats.feature_time {
            println!("  Feature extraction: {:.2}s", ft.as_secs_f64());
        }
        if let Some(fpt) = stats.fingerprint_time {
            println!("  Fingerprinting: {:.2}s", fpt.as_secs_f64());
        }
    }
}

/// Print just the port number (quiet mode)
pub fn print_port_quiet(port: u16, service: Option<&str>) {
    if let Some(svc) = service {
        println!("{}:{}", port, svc);
    } else {
        println!("{}", port);
    }
}

/// Print version information
pub fn print_version(verbose: bool) {
    println!("specter {}", env!("CARGO_PKG_VERSION"));

    if verbose {
        if let Ok(rustc) = std::env::var("RUSTC_VERSION") {
            println!("Built with Rust {}", rustc);
        }
        println!();
        println!("Features:");
        println!("  • Fast async port scanning");
        println!("  • Multi-protocol probing (HTTP, TLS, SSH, FTP, SMTP)");
        println!("  • Service fingerprinting");
        println!("  • CVE detection");
        println!("  • JSON output for automation");
    }
}

/// Helper to create colored or plain text based on settings
pub trait ColorizeExt {
    fn colorize(&self, color: Color, enabled: bool) -> String;
}

#[derive(Debug, Clone, Copy)]
pub enum Color {
    Red,
    Green,
    Yellow,
    Blue,
    Cyan,
    White,
    Dim,
}

impl ColorizeExt for str {
    fn colorize(&self, color: Color, enabled: bool) -> String {
        if !enabled {
            return self.to_string();
        }

        match color {
            Color::Red => self.red().to_string(),
            Color::Green => self.green().to_string(),
            Color::Yellow => self.yellow().to_string(),
            Color::Blue => self.blue().to_string(),
            Color::Cyan => self.cyan().to_string(),
            Color::White => self.white().to_string(),
            Color::Dim => self.dimmed().to_string(),
        }
    }
}

/// Keep old functions for compatibility
pub use crate::feature::ExtractionError;
pub use crate::probe::{ProbeError, ProbeResponse};

/// Print probe results (legacy compatibility)
pub fn print_probe_results(port: u16, responses: &[Result<ProbeResponse, ProbeError>]) {
    for response in responses {
        match response {
            Ok(r) => {
                print!("Port {} → {} ", port, r.protocol);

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
            }
            Err(_) => {}
        }
    }
}

/// Print feature results (legacy compatibility)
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
                    }
                    crate::feature::FeatureData::Ssh(ssh) => {
                        println!("    Software: {}", ssh.software_version);
                    }
                    crate::feature::FeatureData::Tls(tls) => {
                        if let Some(version) = &tls.tls_version {
                            println!("    Version: {}", version);
                        }
                        if let Some(cipher) = &tls.cipher_suite {
                            println!("    Cipher: {}", cipher);
                        }
                    }
                    _ => {}
                }
            }
            Err(_e) => {}
        }
    }
}

/// Print fingerprint (legacy compatibility)
pub fn print_fingerprint_legacy(port: u16, match_result: &FingerprintMatch, features: &[Features]) {
    print_fingerprint(&OutputManager::new(Verbosity::Normal, true, false), port, match_result, features);
}
