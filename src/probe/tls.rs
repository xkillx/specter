use super::{Probe, ProbeError, ProbeResponse};
use async_trait::async_trait;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

#[derive(Clone)]
pub struct TlsProbe;

#[async_trait]
impl Probe for TlsProbe {
    fn name(&self) -> &str {
        "tls"
    }

    fn protocol(&self) -> &str {
        "TLS"
    }

    fn default_ports(&self) -> Vec<u16> {
        vec![443, 8443, 9443]
    }

    async fn execute(
        &self,
        target: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<ProbeResponse, ProbeError> {
        use native_tls::TlsConnector;
        use tokio_native_tls::TlsConnector as TokioTlsConnector;

        let connector = TlsConnector::builder()
            .danger_accept_invalid_certs(true) // Accept self-signed certs
            .danger_accept_invalid_hostnames(true)
            .build()
            .map_err(|e| ProbeError::TlsError(e.to_string()))?;

        let stream = tokio::time::timeout(
            timeout,
            TcpStream::connect(format!("{}:{}", target, port))
        )
        .await
        .map_err(|_| ProbeError::Timeout)??;

        let start = Instant::now();

        // Perform TLS handshake
        let _tls_stream = tokio::time::timeout(
            timeout,
            TokioTlsConnector::from(connector).connect(target, stream),
        )
        .await
        .map_err(|_| ProbeError::Timeout)?
        .map_err(|e| ProbeError::TlsError(e.to_string()))?;

        let elapsed = start.elapsed();

        // Extract certificate information
        let mut metadata = std::collections::HashMap::new();
        metadata.insert(
            "handshake_time_ms".to_string(),
            elapsed.as_millis().to_string(),
        );

        // Note: tokio_native_tls::TlsStream doesn't expose peer_certificate directly
        // We can still confirm TLS handshake completed
        metadata.insert("handshake_successful".to_string(), "true".to_string());

        Ok(ProbeResponse {
            protocol: "TLS".to_string(),
            success: true,
            raw_data: vec![],
            metadata,
        })
    }
}
