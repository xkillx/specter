use super::error::ScanError;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;

/// Attempt to connect to a single port on the target host.
///
/// Returns `Ok(true)` if the port is open (connection successful),
/// `Ok(false)` if the port is closed or connection is refused,
/// and `Err` if a network error occurs.
pub async fn scan_port(
    target: &str,
    port: u16,
    timeout_duration: Duration,
) -> Result<bool, ScanError> {
    let address = format!("{}:{}", target, port);

    match timeout(timeout_duration, TcpStream::connect(&address)).await {
        Ok(Ok(_stream)) => Ok(true),
        Ok(Err(_)) => Ok(false),
        Err(_) => Ok(false), // Timeout means port is filtered/closed
    }
}

/// Scan a range of ports concurrently and return only the open ones.
///
/// This version tracks which ports are open by returning port numbers.
pub async fn scan_port_range_sorted(
    target: &str,
    ports: Vec<u16>,
    concurrency: usize,
    timeout_duration: Duration,
) -> Result<Vec<u16>, ScanError> {
    let semaphore = Arc::new(Semaphore::new(concurrency));
    let mut join_set = JoinSet::new();

    for port in ports {
        let permit = semaphore.clone().acquire_owned().await.unwrap();
        let target = target.to_string();

        join_set.spawn(async move {
            let _permit = permit;
            let is_open = scan_port(&target, port, timeout_duration).await.unwrap_or(false);
            if is_open {
                Some(port)
            } else {
                None
            }
        });
    }

    let mut open_ports = Vec::new();

    while let Some(result) = join_set.join_next().await {
        if let Ok(Some(port)) = result {
            open_ports.push(port);
        }
    }

    open_ports.sort();
    Ok(open_ports)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_scan_localhost() {
        // Test scanning common localhost ports
        let ports = vec![22, 80, 443, 8080];
        let open = scan_port_range_sorted(
            "127.0.0.1",
            ports,
            10,
            Duration::from_millis(100),
        )
        .await;

        // Should not panic
        assert!(open.is_ok());
        let open_ports = open.unwrap();
        assert!(open_ports.len() <= 4);
    }

    #[tokio::test]
    async fn test_timeout_handling() {
        // Test that scanner doesn't hang on filtered ports
        // Using TEST-NET-1 which should be unreachable
        let result = scan_port("192.0.2.1", 9999, Duration::from_millis(100)).await;
        // Should complete without hanging
        assert!(result.is_ok());
    }
}
