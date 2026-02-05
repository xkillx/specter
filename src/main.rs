mod cli;
mod config;
mod error;
mod scanner;
mod probe;
mod feature;
mod fingerprint;
mod output;
mod json_output;

use clap::Parser;
use cli::{Cli, Commands, ScanProfile, parse_ports};
use config::Config;
use error::{SpecterError, Result as SpecterResult};
use probe::ProbeRegistry;
use feature::FeatureExtractorRegistry;
use fingerprint::FingerprintMatcher;
use output::{OutputManager, Verbosity, ScanStats, print_header, print_summary, print_fingerprint, print_version, print_open_port, print_no_open_ports, print_port_quiet};
use json_output::JsonOutput;
use std::time::{Duration, Instant};
use std::collections::HashMap;
use std::fs;

#[tokio::main]
async fn main() {
    // Parse CLI arguments
    let cli = Cli::parse();

    // Determine verbosity level
    let verbosity = Verbosity::from_levels(cli.verbose, cli.quiet);

    // Determine if colors should be enabled
    let colored = !cli.no_color && console::colors_enabled();

    // Create output manager
    let output_manager = OutputManager::new(verbosity, colored, true);

    // Load config file if available
    let config = cli.config
        .as_ref()
        .and_then(|path| Config::from_file(path).ok())
        .or_else(|| Config::load_default());

    // Handle commands
    let result = match cli.command {
        Commands::Version { verbose } => {
            print_version(verbose);
            return;
        }
        Commands::Scan { target, ports, concurrency, timeout, probes,
            probe_timeout, json, json_compact, json_output, features,
            fingerprint, min_confidence, fingerprint_db, profile } => {
            run_scan(
                &output_manager,
                config.as_ref(),
                &target,
                &ports,
                concurrency,
                timeout,
                probes,
                probe_timeout,
                json,
                json_compact,
                json_output.as_deref().map(|p| p.to_str()).flatten(),
                features,
                fingerprint,
                min_confidence,
                &fingerprint_db,
                profile.as_ref(),
            ).await
        }
    };

    // Handle errors with proper exit codes
    match result {
        Ok(_) => {
            // Success - exit with code 0
            std::process::exit(0);
        }
        Err(e) => {
            // Print error and exit with appropriate code
            match &e {
                SpecterError::Network(net_err) => {
                    output_manager.error(&format!("{}", net_err.display()));
                }
                SpecterError::Protocol(proto_err) => {
                    // Protocol errors are warnings, don't exit
                    eprintln!("{}", proto_err.display());
                    return;
                }
                SpecterError::Config(config_err) => {
                    output_manager.error(&format!("{}", config_err.display()));
                }
                SpecterError::Fingerprint(fp_err) => {
                    output_manager.error(&format!("{}", fp_err.display()));
                }
                SpecterError::Io(io_err) => {
                    output_manager.error(&format!("{}", io_err.display()));
                }
            }

            // Exit with appropriate error code
            std::process::exit(e.exit_code());
        }
    }
}

async fn run_scan(
    manager: &OutputManager,
    config: Option<&Config>,
    target: &str,
    ports: &str,
    mut concurrency: usize,
    mut timeout: u64,
    mut enable_probes: bool,
    mut probe_timeout: u64,
    json: bool,
    json_compact: bool,
    json_output: Option<&str>,
    mut enable_features: bool,
    mut enable_fingerprint: bool,
    min_confidence: f64,
    fingerprint_db: &str,
    profile: Option<&ScanProfile>,
) -> SpecterResult<()> {
    let scan_start = Instant::now();
    let mut stats = ScanStats::default();

    // Apply profile if specified
    if let Some(profile) = profile {
        concurrency = profile.concurrency();
        timeout = profile.timeout();
        enable_probes = profile.probes();
        probe_timeout = profile.probe_timeout();
        enable_features = profile.features();
        enable_fingerprint = profile.fingerprint();
    }

    // Apply config defaults if values weren't explicitly set
    // Note: CLI args override config, but for now we'll use CLI values
    let ports_str = if ports == "1-1000" {
        config.map(|c| c.defaults.ports.clone()).unwrap_or_else(|| ports.to_string())
    } else {
        ports.to_string()
    };

    // Parse port range
    let port_list = parse_ports(&ports_str)
        .map_err(|e| SpecterError::Config(error::ConfigError::InvalidPortRange {
            range: ports_str.clone(),
            reason: e.to_string(),
        }))?;

    stats.ports_scanned = port_list.len();

    // Print scan header
    if !json {
        print_header(manager, target, port_list.len());
    }

    // === PHASE 1: Port Scanning ===
    manager.info(&format!("Scanning {} ports...", port_list.len()));

    let scan_start_time = Instant::now();
    let progress = manager.progress_bar(port_list.len() as u64);

    let open_ports = scanner::scan_port_range_sorted(
        target,
        port_list,
        concurrency,
        Duration::from_millis(timeout),
    )
    .await
    .map_err(|_e| {
        progress.finish();
        SpecterError::Network(error::NetworkError::HostUnreachable {
            host: target.to_string(),
        })
    })?;

    progress.finish();
    stats.scanning_time = scan_start_time.elapsed();
    stats.open_ports = open_ports.len();

    if !json {
        for port in &open_ports {
            print_open_port(manager, *port);
        }

        if open_ports.is_empty() {
            print_no_open_ports(manager, target);
        }
    }

    // Initialize JSON output structure if needed
    let mut json_out = if json {
        Some(JsonOutput::new(target.to_string(), 0))
    } else {
        None
    };

    // If no open ports, we're done (unless JSON output)
    if open_ports.is_empty() {
        stats.scan_duration = scan_start.elapsed();
        if !json {
            print_summary(manager, &stats, target);
        }

        if let Some(ref mut json_struct) = json_out {
            json_struct.target.scan_duration_ms = scan_start.elapsed().as_millis() as u64;
            let json_str = if json_compact {
                json_struct.to_json_compact()?
            } else {
                json_struct.to_json()?
            };

            if let Some(path) = json_output {
                fs::write(path, &json_str)?;
            } else {
                println!("{}", json_str);
            }
        }

        return Ok(());
    }

    // === PHASE 2: Protocol Probing ===
    let mut probe_results: HashMap<u16, Vec<Result<probe::ProbeResponse, probe::ProbeError>>> = HashMap::new();

    if enable_probes {
        let probe_start = Instant::now();
        manager.info("Running protocol probes...");

        let registry = ProbeRegistry::new();
        let spinner = manager.spinner(&format!("Probing {} open ports...", open_ports.len()));

        for port in &open_ports {
            let results = registry.probe_port(
                target,
                *port,
                Duration::from_millis(probe_timeout),
            ).await;

            if !results.is_empty() {
                probe_results.insert(*port, results);
            }
        }

        spinner.finish();
        stats.probing_time = Some(probe_start.elapsed());
    }

    // === PHASE 3: Feature Extraction ===
    let mut feature_results: HashMap<u16, Vec<Result<feature::Features, feature::ExtractionError>>> = HashMap::new();

    if enable_features {
        let feature_start = Instant::now();
        manager.info("Extracting features...");

        let feature_registry = FeatureExtractorRegistry::new();
        let spinner = manager.spinner("Extracting features from responses...");

        for (port, results) in &probe_results {
            let successful_responses: Vec<probe::ProbeResponse> = results
                .iter()
                .filter_map(|r| r.as_ref().ok())
                .cloned()
                .collect();

            if !successful_responses.is_empty() {
                let features = feature_registry.extract_from_responses(&successful_responses);
                feature_results.insert(*port, features);
            }
        }

        spinner.finish();
        stats.feature_time = Some(feature_start.elapsed());
    }

    // === PHASE 4: Fingerprinting ===
    let fingerprint_matcher = if enable_fingerprint {
        let fp_start = Instant::now();
        manager.info(&format!("Loading fingerprint database from {}...", fingerprint_db));

        match fingerprint::FingerprintDatabase::from_file(fingerprint_db) {
            Ok(db) => {
                manager.info(&format!("Fingerprint database loaded with {} rules", db.all_rules().len()));
                stats.fingerprint_time = Some(fp_start.elapsed());
                Some(FingerprintMatcher::new(db).with_min_confidence(min_confidence))
            }
            Err(e) => {
                manager.warning(&format!("Failed to load fingerprint database: {}", e));
                manager.info("Continuing without fingerprinting...");
                stats.fingerprint_time = Some(fp_start.elapsed());
                None
            }
        }
    } else {
        None
    };

    // === Output Results ===
    if json {
        // JSON output
        if let Some(ref mut json_struct) = json_out {
            json_struct.target.scan_duration_ms = scan_start.elapsed().as_millis() as u64;

            for port in &open_ports {
                let mut port_result = json_output::PortResult::new(*port, "open");

                // Add features
                if let Some(features) = feature_results.get(port) {
                    let valid_features: Vec<feature::Features> = features
                        .iter()
                        .filter_map(|f| f.as_ref().ok())
                        .cloned()
                        .collect();

                    port_result.add_features(&valid_features);

                    // Fingerprint matching
                    if let Some(matcher) = &fingerprint_matcher {
                        if let Some(match_result) = matcher.match_features(&valid_features).ok().flatten() {
                            port_result.set_fingerprint(&match_result);
                            stats.services_identified += 1;
                        }
                    }
                }

                json_struct.add_port_result(*port, port_result);
            }

            let json_str = if json_compact {
                json_struct.to_json_compact()?
            } else {
                json_struct.to_json()?
            };

            if let Some(path) = json_output {
                fs::write(path, &json_str)?;
                manager.success(&format!("JSON output written to {}", path));
            } else {
                println!("{}", json_str);
            }
        }
    } else {
        // Human-readable output
        for port in &open_ports {
            if let Some(features) = feature_results.get(port) {
                let valid_features: Vec<feature::Features> = features
                    .iter()
                    .filter_map(|f| f.as_ref().ok())
                    .cloned()
                    .collect();

                if let Some(matcher) = &fingerprint_matcher {
                    if let Some(match_result) = matcher.match_features(&valid_features).ok().flatten() {
                        stats.services_identified += 1;
                        stats.total_cves += match_result.cves.len();
                        print_fingerprint(manager, *port, &match_result, &valid_features);
                    } else if manager.verbosity() >= Verbosity::Verbose {
                        // Show features even if no match
                        output::print_features(*port, features);
                    }
                } else if manager.verbosity() >= Verbosity::Verbose {
                    output::print_features(*port, features);
                }
            } else if manager.verbosity() >= Verbosity::Verbose {
                // Just show that the port is open
                print_port_quiet(*port, None);
            }
        }
    }

    // Finalize stats
    stats.scan_duration = scan_start.elapsed();

    if !json {
        print_summary(manager, &stats, target);
    }

    Ok(())
}
