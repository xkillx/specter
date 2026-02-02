use super::{Probe, ProbeError, ProbeResponse};
use async_trait::async_trait;
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;

#[derive(Clone)]
pub struct SmtpProbe;

#[async_trait]
impl Probe for SmtpProbe {
    fn name(&self) -> &str {
        "smtp"
    }

    fn protocol(&self) -> &str {
        "SMTP"
    }

    fn default_ports(&self) -> Vec<u16> {
        vec![25, 587, 2525]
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

        let start = Instant::now();

        // SMTP servers send greeting immediately
        // We need to split the stream for reading and writing
        let (reader, mut writer) = stream.split();
        let mut reader = BufReader::new(reader);
        let mut greeting = String::new();

        tokio::time::timeout(timeout, reader.read_line(&mut greeting))
            .await
            .map_err(|_| ProbeError::Timeout)??;

        // Send EHLO to get more information
        let ehlo = format!("EHLO {}\r\n", target);
        tokio::time::timeout(timeout, writer.write_all(ehlo.as_bytes()))
            .await
            .map_err(|_| ProbeError::Timeout)??;

        let mut ehlo_response = String::new();
        tokio::time::timeout(timeout, reader.read_line(&mut ehlo_response))
            .await
            .map_err(|_| ProbeError::Timeout)??;

        let elapsed = start.elapsed();

        let mut metadata = std::collections::HashMap::new();
        metadata.insert("banner".to_string(), greeting.trim().to_string());
        metadata.insert(
            "ehlo_response".to_string(),
            ehlo_response.trim().to_string(),
        );
        metadata.insert(
            "response_time_ms".to_string(),
            elapsed.as_millis().to_string(),
        );

        // Parse SMTP response code
        if let Some(code) = greeting.split_whitespace().next() {
            metadata.insert("response_code".to_string(), code.to_string());
        }

        // Extract mail server name from banner
        // Format: "220 mail.example.com ESMTP Postfix"
        let parts: Vec<&str> = greeting.split_whitespace().collect();
        if parts.len() >= 2 {
            metadata.insert("server_name".to_string(), parts[1].to_string());
        }
        if parts.len() >= 3 {
            metadata.insert("server_type".to_string(), parts[2].to_string());
        }

        Ok(ProbeResponse {
            protocol: "SMTP".to_string(),
            success: true,
            raw_data: greeting.into_bytes(),
            metadata,
        })
    }
}
