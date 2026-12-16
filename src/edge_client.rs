use std::time::Duration;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeHealth {
    pub version: String,
    pub uptime_s: u64,
    pub agent_addr: String,
    pub cert_pin: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesiredTunnel {
    pub id: String,
    pub token_hash: String,
    pub protocol: String,
    pub hostname: Option<String>,
    pub public_port: Option<u16>,
    pub target_host: String,
    pub target_port: u16,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeTunnelStatus {
    pub id: String,
    pub online: bool,
    pub connected_since: Option<u64>,
    pub connections: u64,
    pub bytes_tx: u64,
    pub bytes_rx: u64,
    pub bind_error: Option<String>,
}

#[derive(Clone)]
pub struct EdgeClient {
    http: reqwest::Client,
    base_url: String,
    secret: String,
}

impl EdgeClient {
    pub fn new(base_url: String, secret: String) -> Self {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .connect_timeout(Duration::from_secs(2))
            .build()
            .expect("reqwest client builds");
        Self {
            http,
            base_url: base_url.trim_end_matches('/').to_string(),
            secret,
        }
    }

    async fn parse_json<T: serde::de::DeserializeOwned>(
        result: reqwest::Result<reqwest::Response>,
    ) -> Result<T, String> {
        let response = result.map_err(|e| format!("edge request failed: {e}"))?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await.unwrap_or_default();
            let snippet: String = body.chars().take(200).collect();
            return Err(format!("edge returned {status}: {snippet}"));
        }
        response
            .json::<T>()
            .await
            .map_err(|e| format!("invalid edge response: {e}"))
    }

    pub async fn health(&self) -> Result<EdgeHealth, String> {
        let req = self
            .http
            .get(format!("{}/v1/health", self.base_url))
            .bearer_auth(&self.secret);
        Self::parse_json(req.send().await).await
    }

    pub async fn check_port(&self, protocol: &str, port: u16) -> Result<bool, String> {
        let req = self
            .http
            .post(format!("{}/v1/check-port", self.base_url))
            .bearer_auth(&self.secret)
            .json(&serde_json::json!({ "protocol": protocol, "port": port }));
        let value: serde_json::Value = Self::parse_json(req.send().await).await?;
        value
            .get("available")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| "edge returned an invalid availability response".to_string())
    }

    pub async fn sync(&self, tunnels: &[DesiredTunnel]) -> Result<Vec<EdgeTunnelStatus>, String> {
        let req = self
            .http
            .post(format!("{}/v1/sync", self.base_url))
            .bearer_auth(&self.secret)
            .json(&serde_json::json!({ "tunnels": tunnels }));
        let value: serde_json::Value = Self::parse_json(req.send().await).await?;
        let statuses = value
            .get("statuses")
            .cloned()
            .ok_or_else(|| "edge response missing statuses".to_string())?;
        serde_json::from_value(statuses).map_err(|e| format!("invalid status list: {e}"))
    }
}
