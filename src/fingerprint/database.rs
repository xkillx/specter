use super::{FingerprintRule, FingerprintError};
use serde_yaml;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

/// Fingerprint database containing all rules
#[derive(Debug, Clone)]
pub struct FingerprintDatabase {
    /// All fingerprint rules
    pub rules: Vec<FingerprintRule>,

    /// Rules indexed by service name
    pub by_service: HashMap<String, Vec<usize>>,

    /// Rules indexed by protocol
    pub by_protocol: HashMap<String, Vec<usize>>,

    /// CVE mappings
    pub cves: HashMap<String, HashMap<String, Vec<String>>>,
}

impl FingerprintDatabase {
    /// Load database from YAML file
    pub fn from_file<P: AsRef<Path>>(path: P) -> Result<Self, FingerprintError> {
        let content = fs::read_to_string(path).map_err(|e| {
            FingerprintError::DatabaseLoadError(format!("Failed to read file: {}", e))
        })?;

        Self::from_yaml(&content)
    }

    /// Load database from YAML string
    pub fn from_yaml(content: &str) -> Result<Self, FingerprintError> {
        let parsed: serde_yaml::Value = serde_yaml::from_str(content).map_err(|e| {
            FingerprintError::DatabaseLoadError(format!("Failed to parse YAML: {}", e))
        })?;

        let rules: Vec<FingerprintRule> = parsed
            .get("rules")
            .and_then(|v| serde_yaml::from_value(v.clone()).ok())
            .unwrap_or_default();

        let cves: HashMap<String, HashMap<String, Vec<String>>> = parsed
            .get("cves")
            .and_then(|v| serde_yaml::from_value(v.clone()).ok())
            .unwrap_or_default();

        Self::new(rules, cves)
    }

    /// Create new database
    pub fn new(
        rules: Vec<FingerprintRule>,
        cves: HashMap<String, HashMap<String, Vec<String>>>,
    ) -> Result<Self, FingerprintError> {
        // Validate rules
        for rule in &rules {
            Self::validate_rule(rule)?;
        }

        let mut by_service = HashMap::new();
        let mut by_protocol = HashMap::new();

        for (idx, rule) in rules.iter().enumerate() {
            by_service
                .entry(rule.service.clone())
                .or_insert_with(Vec::new)
                .push(idx);

            by_protocol
                .entry(rule.protocol.clone())
                .or_insert_with(Vec::new)
                .push(idx);
        }

        Ok(Self {
            rules,
            by_service,
            by_protocol,
            cves,
        })
    }

    /// Validate a fingerprint rule
    fn validate_rule(rule: &FingerprintRule) -> Result<(), FingerprintError> {
        if rule.service.is_empty() {
            return Err(FingerprintError::InvalidRule(
                "Service name cannot be empty".to_string(),
            ));
        }

        if rule.weight < 0.0 || rule.weight > 1.0 {
            return Err(FingerprintError::InvalidRule(format!(
                "Weight must be between 0.0 and 1.0, got {}",
                rule.weight
            )));
        }

        // Validate regex patterns
        if let Some(conditions) = &rule.conditions.http {
            if let Some(pattern) = &conditions.server_pattern {
                regex::Regex::new(pattern).map_err(|e| {
                    FingerprintError::InvalidPattern(format!("Invalid server_pattern: {}", e))
                })?;
            }
        }

        Ok(())
    }

    /// Get rules for a specific protocol
    pub fn get_rules_for_protocol(&self, protocol: &str) -> Vec<&FingerprintRule> {
        self.by_protocol
            .get(protocol)
            .map(|indices| indices.iter().map(|&i| &self.rules[i]).collect())
            .unwrap_or_default()
    }

    /// Get rules for a specific service
    pub fn get_rules_for_service(&self, service: &str) -> Vec<&FingerprintRule> {
        self.by_service
            .get(service)
            .map(|indices| indices.iter().map(|&i| &self.rules[i]).collect())
            .unwrap_or_default()
    }

    /// Get all rules
    pub fn all_rules(&self) -> &[FingerprintRule] {
        &self.rules
    }

    /// Get CVEs for a service version
    pub fn get_cves(&self, service: &str, version: &str) -> Vec<String> {
        self.cves
            .get(&service.to_lowercase())
            .and_then(|versions| {
                // Try exact match first
                if let Some(cves) = versions.get(version) {
                    return Some(cves.clone());
                }

                // Try pattern matching
                for (pattern, cves) in versions {
                    if let Ok(re) = regex::Regex::new(pattern) {
                        if re.is_match(version) {
                            return Some(cves.clone());
                        }
                    }
                }
                None
            })
            .unwrap_or_default()
    }

    /// Create empty database
    pub fn empty() -> Self {
        Self {
            rules: Vec::new(),
            by_service: HashMap::new(),
            by_protocol: HashMap::new(),
            cves: HashMap::new(),
        }
    }
}

impl Default for FingerprintDatabase {
    fn default() -> Self {
        Self::empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_database_loading() {
        let yaml = r#"
        rules:
          - id: test_rule
            service: TestService
            description: "Test rule"
            protocol: HTTP
            weight: 0.8
            conditions:
              http:
                server_pattern: "test.*"
        "#;

        let db = FingerprintDatabase::from_yaml(yaml).unwrap();
        assert_eq!(db.all_rules().len(), 1);
        assert_eq!(db.all_rules()[0].service, "TestService");
    }

    #[test]
    fn test_empty_database() {
        let db = FingerprintDatabase::empty();
        assert_eq!(db.all_rules().len(), 0);
    }

    #[test]
    fn test_invalid_weight() {
        let yaml = r#"
        rules:
          - id: bad_rule
            service: BadService
            description: "Bad rule with invalid weight"
            protocol: HTTP
            weight: 1.5
            conditions: {}
        "#;

        assert!(FingerprintDatabase::from_yaml(yaml).is_err());
    }

    #[test]
    fn test_invalid_pattern() {
        let yaml = r#"
        rules:
          - id: bad_pattern
            service: BadPattern
            description: "Bad pattern"
            protocol: HTTP
            weight: 0.5
            conditions:
              http:
                server_pattern: "[invalid("
        "#;

        assert!(FingerprintDatabase::from_yaml(yaml).is_err());
    }

    #[test]
    fn test_get_cves() {
        let yaml = r#"
        rules: []
        cves:
          nginx:
            "1.18.0":
              - "CVE-2021-23017"
            "1\\.19\\..*":
              - "CVE-2021-XYZ"
        "#;

        let db = FingerprintDatabase::from_yaml(yaml).unwrap();

        // Exact match
        let cves = db.get_cves("nginx", "1.18.0");
        assert_eq!(cves, vec!["CVE-2021-23017"]);

        // Pattern match
        let cves = db.get_cves("nginx", "1.19.5");
        assert_eq!(cves, vec!["CVE-2021-XYZ"]);

        // No match
        let cves = db.get_cves("nginx", "2.0.0");
        assert!(cves.is_empty());
    }
}
