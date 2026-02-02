use super::{Probe, ProbeError, ProbeResponse};
use async_trait::async_trait;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Clone)]
pub struct HttpProbe;

#[async_trait]
impl Probe for HttpProbe {
    fn name(&self) -> &str {
        "http"
    }

    fn protocol(&self) -> &str {
        "HTTP"
    }

    fn default_ports(&self) -> Vec<u16> {
        vec![80, 8080, 8000, 8008, 3000, 5000, 9000]
    }

    async fn execute(
        &self,
        target: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<ProbeResponse, ProbeError> {
        let addr = format!("{}:{}", target, port);

        // Connect with timeout
        let mut stream = tokio::time::timeout(timeout, TcpStream::connect(&addr))
            .await
            .map_err(|_| ProbeError::Timeout)??;

        // Send HTTP GET request
        let request = format!(
            "GET / HTTP/1.1\r\n\
             Host: {}\r\n\
             User-Agent: Specter/0.1\r\n\
             Connection: close\r\n\r\n",
            target
        );

        let start = Instant::now();
        tokio::time::timeout(timeout, stream.write_all(request.as_bytes()))
            .await
            .map_err(|_| ProbeError::Timeout)??;

        // Read response (max 8KB)
        let mut buffer = vec![0u8; 8192];
        let n = tokio::time::timeout(timeout, stream.read(&mut buffer))
            .await
            .map_err(|_| ProbeError::Timeout)??;
        buffer.truncate(n);

        // Extract metadata from response
        let mut metadata = std::collections::HashMap::new();

        let response_str = String::from_utf8_lossy(&buffer);
        if let Some(status_line) = response_str.lines().next() {
            metadata.insert("status_line".to_string(), status_line.to_string());
        }

        // Extract headers
        for line in response_str.lines() {
            if line.is_empty() {
                break;
            }
            if let Some((key, value)) = line.split_once(':') {
                let key = key.trim().to_lowercase();
                let value = value.trim().to_string();
                metadata.insert(key, value);
            }
        }

        let elapsed = start.elapsed();
        metadata.insert(
            "response_time_ms".to_string(),
            elapsed.as_millis().to_string(),
        );

        Ok(ProbeResponse {
            protocol: "HTTP".to_string(),
            success: true,
            raw_data: buffer,
            metadata,
        })
    }
}
