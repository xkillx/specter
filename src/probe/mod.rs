pub mod http;
pub mod tls;
pub mod ssh;
pub mod ftp;
pub mod smtp;
pub mod registry;

pub use registry::ProbeRegistry;

use async_trait::async_trait;
use std::collections::HashMap;
use std::time::Duration;

/// Represents a raw response from a service
#[derive(Debug, Clone)]
pub struct ProbeResponse {
    pub protocol: String,
    pub success: bool,
    pub raw_data: Vec<u8>,
    pub metadata: HashMap<String, String>,
}

/// Abstract probe for protocol detection
#[async_trait]
pub trait Probe: Send + Sync {
    /// Get the name of this probe
    fn name(&self) -> &str;

    /// Get the protocol this probe detects
    fn protocol(&self) -> &str;

    /// Get default ports for this probe
    fn default_ports(&self) -> Vec<u16>;

    /// Execute the probe against a target:port
    async fn execute(
        &self,
        target: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<ProbeResponse, ProbeError>;

    /// Check if this probe should run for a given port
    fn should_probe(&self, port: u16) -> bool {
        self.default_ports().contains(&port)
    }
}

/// Cloneable trait object for probes
pub trait ProbeClone: Send + Sync {
    fn clone_box(&self) -> Box<dyn Probe>;
}

impl<T: Probe + Clone + 'static> ProbeClone for T {
    fn clone_box(&self) -> Box<dyn Probe> {
        Box::new(self.clone())
    }
}

#[derive(Debug)]
pub enum ProbeError {
    Timeout,
    ConnectionRefused,
    InvalidResponse,
    IoError(std::io::Error),
    TlsError(String),
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbeError::Timeout => write!(f, "Probe timed out"),
            ProbeError::ConnectionRefused => write!(f, "Connection refused"),
            ProbeError::InvalidResponse => write!(f, "Invalid protocol response"),
            ProbeError::IoError(e) => write!(f, "IO error: {}", e),
            ProbeError::TlsError(e) => write!(f, "TLS error: {}", e),
        }
    }
}

impl std::error::Error for ProbeError {}

impl From<std::io::Error> for ProbeError {
    fn from(err: std::io::Error) -> Self {
        ProbeError::IoError(err)
    }
}
