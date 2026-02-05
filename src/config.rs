//! Configuration file handling for Specter
//!
//! Supports loading configuration from YAML files with XDG directory support.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::fs;
use std::env;

/// Default configuration file name
const DEFAULT_CONFIG_NAME: &str = "specter.yaml";

/// Specter configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    /// Default scan options
    #[serde(default)]
    pub defaults: DefaultsConfig,

    /// Output preferences
    #[serde(default)]
    pub output: OutputConfig,

    /// Fingerprinting settings
    #[serde(default)]
    pub fingerprinting: FingerprintingConfig,

    /// Color settings
    #[serde(default)]
    pub colors: ColorsConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            defaults: DefaultsConfig::default(),
            output: OutputConfig::default(),
            fingerprinting: FingerprintingConfig::default(),
            colors: ColorsConfig::default(),
        }
    }
}

/// Default scan options
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefaultsConfig {
    /// Default port range
    #[serde(default = "default_ports")]
    pub ports: String,

    /// Default concurrency
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,

    /// Default timeout in milliseconds
    #[serde(default = "default_timeout")]
    pub timeout: u64,

    /// Default probe timeout in milliseconds
    #[serde(default = "default_probe_timeout")]
    pub probe_timeout: u64,
}

impl Default for DefaultsConfig {
    fn default() -> Self {
        Self {
            ports: default_ports(),
            concurrency: default_concurrency(),
            timeout: default_timeout(),
            probe_timeout: default_probe_timeout(),
        }
    }
}

fn default_ports() -> String {
    "1-1000".to_string()
}

fn default_concurrency() -> usize {
    100
}

fn default_timeout() -> u64 {
    1000
}

fn default_probe_timeout() -> u64 {
    3000
}

/// Output preferences
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutputConfig {
    /// Output format
    #[serde(default = "default_format")]
    pub format: OutputFormat,

    /// Show features in output
    #[serde(default = "default_true")]
    pub show_features: bool,

    /// Show CVEs in output
    #[serde(default = "default_true")]
    pub show_cves: bool,
}

impl Default for OutputConfig {
    fn default() -> Self {
        Self {
            format: default_format(),
            show_features: true,
            show_cves: true,
        }
    }
}

fn default_format() -> OutputFormat {
    OutputFormat::Pretty
}

fn default_true() -> bool {
    true
}

/// Output format options
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum OutputFormat {
    Pretty,
    Json,
    Compact,
}

/// Fingerprinting settings
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FingerprintingConfig {
    /// Enable fingerprinting by default
    #[serde(default = "default_true")]
    pub enabled: bool,

    /// Minimum confidence threshold
    #[serde(default = "default_min_confidence")]
    pub min_confidence: f64,

    /// Path to fingerprint database
    #[serde(default = "default_fingerprint_db")]
    pub database: String,
}

impl Default for FingerprintingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_confidence: default_min_confidence(),
            database: default_fingerprint_db(),
        }
    }
}

fn default_min_confidence() -> f64 {
    0.5
}

fn default_fingerprint_db() -> String {
    "fingerprints.yaml".to_string()
}

/// Color settings
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ColorsConfig {
    /// Enable colored output
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for ColorsConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

impl Config {
    /// Load configuration from a file
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let content = fs::read_to_string(&path)
            .with_context(|| format!("Failed to read config file: {}", path.as_ref().display()))?;

        let config: Config = serde_yaml::from_str(&content)
            .with_context(|| format!("Failed to parse config file: {}", path.as_ref().display()))?;

        Ok(config)
    }

    /// Load configuration from default locations
    ///
    /// Searches in the following order:
    /// 1. $XDG_CONFIG_HOME/specter/specter.yaml
    /// 2. ~/.config/specter/specter.yaml
    /// 3. ./specter.yaml
    pub fn load_default() -> Option<Self> {
        let paths = Self::config_paths();

        for path in paths {
            if path.exists() {
                match Self::from_file(&path) {
                    Ok(config) => return Some(config),
                    Err(e) => {
                        eprintln!("Warning: Failed to load config from {}: {}", path.display(), e);
                    }
                }
            }
        }

        None
    }

    /// Get all possible config file paths in search order
    fn config_paths() -> Vec<PathBuf> {
        let mut paths = Vec::new();

        // XDG_CONFIG_HOME
        if let Ok(xdg_config) = env::var("XDG_CONFIG_HOME") {
            paths.push(PathBuf::from(xdg_config).join("specter").join(DEFAULT_CONFIG_NAME));
        }

        // ~/.config/specter/specter.yaml
        if let Some(home) = dirs::home_dir() {
            paths.push(home.join(".config").join("specter").join(DEFAULT_CONFIG_NAME));
        }

        // Current directory
        paths.push(PathBuf::from(DEFAULT_CONFIG_NAME));

        paths
    }

    /// Create a default config file in the user's config directory
    pub fn create_default() -> Result<PathBuf> {
        let config_dir = dirs::config_dir()
            .ok_or_else(|| anyhow::anyhow!("Could not determine config directory"))?
            .join("specter");

        // Create config directory if it doesn't exist
        fs::create_dir_all(&config_dir)
            .with_context(|| format!("Failed to create config directory: {}", config_dir.display()))?;

        let config_path = config_dir.join(DEFAULT_CONFIG_NAME);

        // Only write if file doesn't exist
        if !config_path.exists() {
            let default_config = Config::default();
            let yaml = serde_yaml::to_string(&default_config)
                .context("Failed to serialize default config")?;

            fs::write(&config_path, yaml)
                .with_context(|| format!("Failed to write config file: {}", config_path.display()))?;
        }

        Ok(config_path)
    }

    /// Save configuration to a file
    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let yaml = serde_yaml::to_string(self)
            .context("Failed to serialize config")?;

        fs::write(&path, yaml)
            .with_context(|| format!("Failed to write config file: {}", path.as_ref().display()))?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_config() {
        let config = Config::default();
        assert_eq!(config.defaults.ports, "1-1000");
        assert_eq!(config.defaults.concurrency, 100);
        assert_eq!(config.defaults.timeout, 1000);
    }

    #[test]
    fn test_serialize_deserialize() {
        let config = Config::default();
        let yaml = serde_yaml::to_string(&config).unwrap();
        let deserialized: Config = serde_yaml::from_str(&yaml).unwrap();

        assert_eq!(config.defaults.ports, deserialized.defaults.ports);
        assert_eq!(config.defaults.concurrency, deserialized.defaults.concurrency);
    }

    #[test]
    fn test_config_paths() {
        let paths = Config::config_paths();
        assert!(!paths.is_empty());

        // Last path should always be ./specter.yaml
        assert_eq!(paths.last().unwrap(), &PathBuf::from("specter.yaml"));
    }
}
