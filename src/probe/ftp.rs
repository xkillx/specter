use super::{Probe, ProbeError, ProbeResponse};
use async_trait::async_trait;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;

#[derive(Clone)]
pub struct FtpProbe;

#[async_trait]
impl Probe for FtpProbe {
    fn name(&self) -> &str {
        "ftp"
    }

    fn protocol(&self) -> &str {
        "FTP"
    }

    fn default_ports(&self) -> Vec<u16> {
        vec![21]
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

        // FTP servers send welcome message immediately
        let mut reader = BufReader::new(stream);
        let mut response = String::new();

        let bytes_read = tokio::time::timeout(timeout, reader.read_line(&mut response))
            .await
            .map_err(|_| ProbeError::Timeout)??;

        let elapsed = start.elapsed();

        if bytes_read == 0 {
            return Err(ProbeError::InvalidResponse);
        }

        let mut metadata = std::collections::HashMap::new();
        metadata.insert("banner".to_string(), response.trim().to_string());
        metadata.insert(
            "response_time_ms".to_string(),
            elapsed.as_millis().to_string(),
        );

        // Parse FTP response code (e.g., "220" from "220 Welcome")
        if let Some(code) = response.split_whitespace().next() {
            metadata.insert("response_code".to_string(), code.to_string());
        }

        Ok(ProbeResponse {
            protocol: "FTP".to_string(),
            success: true,
            raw_data: response.into_bytes(),
            metadata,
        })
    }
}
