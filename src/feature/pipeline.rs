use super::{Extractor, Features, ExtractionError};
use crate::probe::ProbeResponse;
use std::collections::HashMap;
use std::sync::Arc;

/// Registry of feature extractors
pub struct FeatureExtractorRegistry {
    extractors: HashMap<String, Arc<dyn Extractor>>,
}

impl FeatureExtractorRegistry {
    pub fn new() -> Self {
        let mut registry = Self {
            extractors: HashMap::new(),
        };

        registry.register_default_extractors();
        registry
    }

    fn register_default_extractors(&mut self) {
        use super::http::HttpExtractor;
        use super::tls::TlsExtractor;
        use super::ssh::SshExtractor;
        use super::ftp::FtpExtractor;
        use super::smtp::SmtpExtractor;

        self.register(Arc::new(HttpExtractor));
        self.register(Arc::new(TlsExtractor));
        self.register(Arc::new(SshExtractor));
        self.register(Arc::new(FtpExtractor));
        self.register(Arc::new(SmtpExtractor));
    }

    pub fn register(&mut self, extractor: Arc<dyn Extractor>) {
        self.extractors.insert(extractor.protocol().to_string(), extractor);
    }

    /// Extract features from a probe response
    pub fn extract_from_response(
        &self,
        response: &ProbeResponse,
    ) -> Result<Features, ExtractionError> {
        let protocol = &response.protocol;

        let extractor = self
            .extractors
            .get(protocol)
            .ok_or_else(|| {
                ExtractionError::MissingRequiredField(format!("No extractor for protocol: {}", protocol))
            })?;

        extractor.extract(response)
    }

    /// Extract features from multiple probe responses
    pub fn extract_from_responses(
        &self,
        responses: &[ProbeResponse],
    ) -> Vec<Result<Features, ExtractionError>> {
        responses
            .iter()
            .map(|r| self.extract_from_response(r))
            .collect()
    }
}

impl Default for FeatureExtractorRegistry {
    fn default() -> Self {
        Self::new()
    }
}
