use super::{http::HttpProbe, tls::TlsProbe, ssh::SshProbe, ftp::FtpProbe, smtp::SmtpProbe};
use super::{Probe, ProbeError, ProbeResponse};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

/// Registry of all available probes
pub struct ProbeRegistry {
    probes: Vec<Arc<dyn Probe>>,
    by_port: HashMap<u16, Vec<Arc<dyn Probe>>>,
}

impl ProbeRegistry {
    pub fn new() -> Self {
        let mut registry = Self {
            probes: Vec::new(),
            by_port: HashMap::new(),
        };

        registry.register_default_probes();
        registry
    }

    fn register_default_probes(&mut self) {
        self.register(HttpProbe);
        self.register(TlsProbe);
        self.register(SshProbe);
        self.register(FtpProbe);
        self.register(SmtpProbe);
    }

    pub fn register<P: Probe + 'static>(&mut self, probe: P) {
        let arc_probe = Arc::new(probe);
        for port in arc_probe.default_ports() {
            self.by_port
                .entry(port)
                .or_insert_with(Vec::new)
                .push(arc_probe.clone());
        }
        self.probes.push(arc_probe);
    }

    /// Get probes for a specific port
    pub fn get_probes_for_port(&self, port: u16) -> Vec<Arc<dyn Probe>> {
        self.by_port.get(&port).cloned().unwrap_or_default()
    }

    /// Get all registered probes
    pub fn all_probes(&self) -> &[Arc<dyn Probe>] {
        &self.probes
    }

    /// Run all applicable probes for a port
    pub async fn probe_port(
        &self,
        target: &str,
        port: u16,
        timeout: Duration,
    ) -> Vec<Result<ProbeResponse, ProbeError>> {
        let probes = self.get_probes_for_port(port);

        let mut results = Vec::new();

        for probe in probes {
            let result = probe.execute(target, port, timeout).await;
            results.push(result);
        }

        results
    }
}

impl Default for ProbeRegistry {
    fn default() -> Self {
        Self::new()
    }
}
