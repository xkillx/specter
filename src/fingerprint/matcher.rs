use super::{FingerprintDatabase, FingerprintMatch, RuleMatch, FingerprintError};
use crate::feature::{Features, FeatureData};
use regex::Regex;
use std::collections::HashMap;

/// Fingerprint matching engine
pub struct FingerprintMatcher {
    database: FingerprintDatabase,
    min_confidence: f64,
}

impl FingerprintMatcher {
    /// Create new matcher with database
    pub fn new(database: FingerprintDatabase) -> Self {
        Self {
            database,
            min_confidence: 0.5, // Default minimum confidence
        }
    }

    /// Set minimum confidence threshold
    pub fn with_min_confidence(mut self, min: f64) -> Self {
        self.min_confidence = min;
        self
    }

    /// Match features against fingerprint database
    pub fn match_features(
        &self,
        features: &[Features],
    ) -> Result<Option<FingerprintMatch>, FingerprintError> {
        if features.is_empty() {
            return Ok(None);
        }

        // Group matches by service
        let mut service_scores: HashMap<String, ServiceMatch> = HashMap::new();

        for feature in features {
            let protocol = &feature.protocol;

            // Get applicable rules for this protocol
            let rules = self.database.get_rules_for_protocol(protocol);

            for rule in rules {
                let rule_match = self.match_rule(rule, feature)?;

                if rule_match.matched {
                    service_scores
                        .entry(rule.service.clone())
                        .or_insert_with(|| ServiceMatch::new(rule.service.clone()))
                        .add_rule(rule_match);
                }
            }
        }

        // Find best matching service
        let best_match = service_scores
            .into_values()
            .filter(|m| m.confidence() >= self.min_confidence)
            .max_by(|a, b| a.confidence().partial_cmp(&b.confidence()).unwrap());

        if let Some(matched) = best_match {
            // Extract version if possible
            let version = self.extract_version(&features);

            // Get CVEs
            let cves = if let Some(v) = &version {
                self.database.get_cves(&matched.service, v)
            } else {
                Vec::new()
            };

            let confidence = matched.confidence();

            Ok(Some(FingerprintMatch {
                service: matched.service,
                version,
                confidence,
                matched_rules: matched.rules,
                total_rules: self.database.all_rules().len(),
                cves,
            }))
        } else {
            Ok(None)
        }
    }

    /// Match a single rule against features
    fn match_rule(
        &self,
        rule: &super::FingerprintRule,
        feature: &Features,
    ) -> Result<RuleMatch, FingerprintError> {
        let mut details = Vec::new();
        let mut matched = false;
        let mut match_count = 0;

        match &feature.data {
            FeatureData::Http(http) => {
                if let Some(conditions) = &rule.conditions.http {
                    // Check server pattern
                    if let Some(pattern) = &conditions.server_pattern {
                        if let Ok(re) = Regex::new(pattern) {
                            if let Some(server) = &http.server {
                                if re.is_match(server) {
                                    match_count += 1;
                                    details.push(format!(
                                        "Server header '{}' matches pattern '{}'",
                                        server, pattern
                                    ));
                                }
                            }
                        }
                    }

                    // Check exact server match
                    if let Some(exact) = &conditions.server_exact {
                        if http.server.as_ref().map(|s| s == exact).unwrap_or(false) {
                            match_count += 1;
                            details.push(format!("Server header exact match: '{}'", exact));
                        }
                    }

                    // Check status code
                    if let Some(code) = conditions.status_code {
                        if http.status_code == Some(code) {
                            match_count += 1;
                            details.push(format!("Status code matches: {}", code));
                        }
                    }

                    // Check required headers
                    if let Some(required) = &conditions.required_headers {
                        let all_present = required.iter().all(|h| http.headers.contains_key(h));

                        if all_present {
                            match_count += 1;
                            details.push(format!("All required headers present: {:?}", required));
                        }
                    }

                    // Check forbidden headers
                    if let Some(forbidden) = &conditions.forbidden_headers {
                        let none_present = forbidden
                            .iter()
                            .all(|h| !http.headers.contains_key(h));

                        if none_present {
                            match_count += 1;
                            details.push(format!("No forbidden headers present: {:?}", forbidden));
                        }
                    }

                    // Check header patterns
                    if let Some(patterns) = &conditions.header_patterns {
                        let pattern_matches = patterns
                            .iter()
                            .filter(|(key, pattern)| {
                                http.headers.get(key.as_str()).map(|value| {
                                    if let Ok(re) = Regex::new(pattern) {
                                        re.is_match(value)
                                    } else {
                                        false
                                    }
                                }).unwrap_or(false)
                            })
                            .count();

                        if pattern_matches > 0 {
                            match_count += pattern_matches;
                            details.push(format!("{} header pattern(s) matched", pattern_matches));
                        }
                    }

                    matched = match_count >= rule.min_matches.max(1);
                }
            }

            FeatureData::Tls(tls) => {
                if let Some(conditions) = &rule.conditions.tls {
                    // Check TLS version
                    if let Some(version) = &conditions.version {
                        if tls.tls_version.as_ref().map(|v| v.contains(version)).unwrap_or(false) {
                            match_count += 1;
                            details.push(format!("TLS version matches: {}", version));
                        }
                    }

                    // Check cipher pattern
                    if let Some(pattern) = &conditions.cipher_pattern {
                        if tls.cipher_suite.as_ref().map(|c| {
                            if let Ok(re) = Regex::new(pattern) {
                                re.is_match(c)
                            } else {
                                false
                            }
                        }).unwrap_or(false) {
                            match_count += 1;
                            details.push(format!("Cipher suite matches pattern: {}", pattern));
                        }
                    }

                    // Check certificate CN pattern
                    if let Some(pattern) = &conditions.cert_cn_pattern {
                        if let Ok(re) = Regex::new(pattern) {
                            if let Some(cert) = &tls.certificate {
                                if re.is_match(&cert.subject_cn) {
                                    match_count += 1;
                                    details.push(format!(
                                        "Certificate CN matches pattern: {}",
                                        pattern
                                    ));
                                }
                            }
                        }
                    }

                    matched = match_count >= rule.min_matches.max(1);
                }
            }

            FeatureData::Ssh(ssh) => {
                if let Some(conditions) = &rule.conditions.ssh {
                    // Check software pattern
                    if let Some(pattern) = &conditions.software_pattern {
                        if let Ok(re) = Regex::new(pattern) {
                            if re.is_match(&ssh.software.name) {
                                match_count += 1;
                                details.push(format!("SSH software matches pattern: {}", pattern));
                            }
                        }
                    }

                    // Check version pattern
                    if let Some(pattern) = &conditions.version_pattern {
                        if let Ok(re) = Regex::new(pattern) {
                            if re.is_match(&ssh.software.version_string) {
                                match_count += 1;
                                details.push(format!("SSH version matches pattern: {}", pattern));
                            }
                        }
                    }

                    // Check comment pattern
                    if let Some(pattern) = &conditions.comment_pattern {
                        if let Ok(re) = Regex::new(pattern) {
                            if let Some(comments) = &ssh.comments {
                                if re.is_match(comments) {
                                    match_count += 1;
                                    details.push(format!("SSH comment matches pattern: {}", pattern));
                                }
                            }
                        }
                    }

                    matched = match_count >= rule.min_matches.max(1);
                }
            }

            FeatureData::Ftp(ftp) => {
                if let Some(conditions) = &rule.conditions.ftp {
                    // Check banner pattern
                    if let Some(pattern) = &conditions.banner_pattern {
                        if let Ok(re) = Regex::new(pattern) {
                            if re.is_match(&ftp.banner) {
                                match_count += 1;
                                details.push(format!("FTP banner matches pattern: {}", pattern));
                            }
                        }
                    }

                    matched = match_count >= rule.min_matches.max(1);
                }
            }

            FeatureData::Smtp(smtp) => {
                if let Some(conditions) = &rule.conditions.smtp {
                    // Check server type pattern
                    if let Some(pattern) = &conditions.server_type_pattern {
                        if let Ok(re) = Regex::new(pattern) {
                            if let Some(server_type) = &smtp.server_type {
                                if re.is_match(server_type) {
                                    match_count += 1;
                                    details.push(format!(
                                        "SMTP server type matches pattern: {}",
                                        pattern
                                    ));
                                }
                            }
                        }
                    }

                    // Check required extensions
                    if let Some(required) = &conditions.required_extensions {
                        let all_present = required.iter().all(|ext| smtp.extensions.contains(ext));

                        if all_present {
                            match_count += 1;
                            details.push(format!("All required extensions present: {:?}", required));
                        }
                    }

                    matched = match_count >= rule.min_matches.max(1);
                }
            }

            FeatureData::Generic(_) => {
                // Generic features don't match specific rules
            }
        }

        Ok(RuleMatch {
            rule_id: rule.id.clone(),
            matched,
            weight: rule.weight,
            details,
        })
    }

    /// Extract version from features
    fn extract_version(&self, features: &[Features]) -> Option<String> {
        for feature in features {
            match &feature.data {
                FeatureData::Http(http) => {
                    if let Some(server) = &http.server {
                        // Try to extract version from server header
                        // e.g., "nginx/1.18.0" -> "1.18.0"
                        if let Some(version) = server.split('/').nth(1) {
                            return Some(version.to_string());
                        }
                    }
                }

                FeatureData::Ssh(ssh) => {
                    return Some(ssh.software.version_string.clone());
                }

                _ => {}
            }
        }

        None
    }
}

/// Accumulated matches for a single service
struct ServiceMatch {
    service: String,
    rules: Vec<RuleMatch>,
    total_weight: f64,
}

impl ServiceMatch {
    fn new(service: String) -> Self {
        Self {
            service,
            rules: Vec::new(),
            total_weight: 0.0,
        }
    }

    fn add_rule(&mut self, rule_match: RuleMatch) {
        if rule_match.matched {
            self.total_weight += rule_match.weight;
        }
        self.rules.push(rule_match);
    }

    /// Calculate confidence based on matched rules
    fn confidence(&self) -> f64 {
        if self.rules.is_empty() {
            return 0.0;
        }

        // Calculate confidence as average of matched rule weights
        let max_weight = self
            .rules
            .iter()
            .map(|r| r.weight)
            .fold(0.0_f64, |acc, w| acc.max(w));

        if max_weight == 0.0 {
            return 0.0;
        }

        (self.total_weight / max_weight).min(1.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_confidence_calculation() {
        let service_match = ServiceMatch {
            service: "nginx".to_string(),
            rules: vec![
                RuleMatch {
                    rule_id: "rule1".to_string(),
                    matched: true,
                    weight: 0.9,
                    details: vec![],
                },
                RuleMatch {
                    rule_id: "rule2".to_string(),
                    matched: true,
                    weight: 0.7,
                    details: vec![],
                },
            ],
            total_weight: 1.6,
        };

        let confidence = service_match.confidence();
        assert!(confidence > 0.8);
    }

    #[test]
    fn test_no_matches_confidence() {
        let service_match = ServiceMatch {
            service: "unknown".to_string(),
            rules: vec![],
            total_weight: 0.0,
        };

        assert_eq!(service_match.confidence(), 0.0);
    }

    #[test]
    fn test_regex_pattern_matching() {
        let pattern = Regex::new(r"^nginx.*").unwrap();
        assert!(pattern.is_match("nginx/1.18.0"));
        assert!(!pattern.is_match("Apache/2.4.41"));
    }
}
