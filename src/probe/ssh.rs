use super::{Probe, ProbeError, ProbeResponse};
use async_trait::async_trait;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;

#[derive(Clone)]
pub struct SshProbe;

#[async_trait]
impl Probe for SshProbe {
    fn name(&self) -> &str {
        "ssh"
    }

    fn protocol(&self) -> &str {
        "SSH"
    }

    fn default_ports(&self) -> Vec<u16> {
        vec![22]
    }

    async fn execute(
        &self,
        target: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<ProbeResponse, ProbeError> {
        let addr = format!("{}:{}", target, port);

        // Connect with timeout
        let stream = tokio::time::timeout(timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| ProbeError::Timeout)??;

        let start = Instant::now();

        // SSH servers send banner immediately on connection
        let mut reader = BufReader::new(stream);
        let mut banner_line = String::new();

        let bytes_read = tokio::time::timeout(timeout, reader.read_line(&mut banner_line))
            .await
            .map_err(|_| ProbeError::Timeout)??;

        let elapsed = start.elapsed();

        if bytes_read == 0 {
            return Err(ProbeError::InvalidResponse);
        }

        let mut metadata = std::collections::HashMap::new();
        metadata.insert("banner".to_string(), banner_line.trim().to_string());
        metadata.insert(
            "banner_response_time_ms".to_string(),
            elapsed.as_millis().to_string(),
        );

        // Parse SSH version from banner
        if banner_line.starts_with("SSH-") {
            if let Some(version) = banner_line.split_whitespace().next() {
                metadata.insert("protocol_version".to_string(), version.to_string());
            }
            if let Some(software) = banner_line.split_whitespace().nth(1) {
                metadata.insert("software_version".to_string(), software.to_string());
            }
        }

        Ok(ProbeResponse {
            protocol: "SSH".to_string(),
            success: true,
            raw_data: banner_line.into_bytes(),
            metadata,
        })
    }
}
