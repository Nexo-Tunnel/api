use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Clone, Default)]
pub struct PortSet {
    ranges: Vec<(u16, u16)>,
}

impl PortSet {
    pub fn parse(spec: &str) -> anyhow::Result<Self> {
        let mut ranges = Vec::new();
        for raw in spec.split(',') {
            let token = raw.trim();
            if token.is_empty() {
                continue;
            }
            let (start, end) = if let Some((a, b)) = token.split_once('-') {
                let start: u16 = a
                    .trim()
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid port in {token:?}"))?;
                let end: u16 = b
                    .trim()
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid port in {token:?}"))?;
                (start, end)
            } else {
                let port: u16 = token
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid port in {token:?}"))?;
                (port, port)
            };
            anyhow::ensure!(start >= 1 && start <= end, "invalid port range {token:?}");
            ranges.push((start, end));
        }
        anyhow::ensure!(!ranges.is_empty(), "empty port set");
        Ok(Self { ranges })
    }

    pub fn contains(&self, port: u16) -> bool {
        self.ranges
            .iter()
            .any(|(start, end)| port >= *start && port <= *end)
    }

    pub fn describe(&self) -> String {
        self.ranges
            .iter()
            .map(|(start, end)| {
                if start == end {
                    start.to_string()
                } else {
                    format!("{start}-{end}")
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[derive(Debug, Clone)]
pub struct Config {
    pub bind: SocketAddr,
    pub data_dir: PathBuf,
    pub web_dir: PathBuf,
    pub edge_control_url: String,
    pub edge_control_secret: String,
    pub session_ttl_days: u64,
    pub cookie_secure: bool,
    pub agent_image: String,
    pub edge_sync_interval_ms: u64,
    pub random_port_range: (u16, u16),
    pub allowed_tcp_ports: Option<PortSet>,
    pub allowed_udp_ports: Option<PortSet>,
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        let bind = std::env::var("NEXO_BIND")
            .unwrap_or_else(|_| "0.0.0.0:8080".into())
            .parse()?;
        let data_dir = std::env::var("NEXO_DATA_DIR")
            .unwrap_or_else(|_| "/var/lib/nexo".into())
            .into();
        let web_dir = std::env::var("NEXO_WEB_DIR")
            .unwrap_or_else(|_| "/opt/nexo/web".into())
            .into();
        let edge_control_url = std::env::var("NEXO_EDGE_CONTROL_URL")
            .unwrap_or_else(|_| "http://10.200.0.1:7444".into())
            .trim_end_matches('/')
            .to_string();
        let edge_control_secret = std::env::var("NEXO_EDGE_CONTROL_SECRET").unwrap_or_default();
        anyhow::ensure!(
            !edge_control_secret.is_empty(),
            "NEXO_EDGE_CONTROL_SECRET is required"
        );
        let session_ttl_days = parse_env("NEXO_SESSION_TTL_DAYS", 7u64)?;
        let cookie_secure = parse_env_bool("NEXO_COOKIE_SECURE", false)?;
        let agent_image = std::env::var("NEXO_AGENT_IMAGE")
            .unwrap_or_else(|_| "ghcr.io/nexo-tunnel/agent:latest".into());
        let edge_sync_interval_ms = parse_env("NEXO_EDGE_SYNC_MS", 2000u64)?;
        let random_port_range = parse_port_range(
            &std::env::var("NEXO_RANDOM_PORT_RANGE").unwrap_or_else(|_| "20000-20050".into()),
        )?;
        let allowed_tcp_ports = parse_optional_port_set("NEXO_ALLOWED_TCP_PORTS")?;
        let allowed_udp_ports = parse_optional_port_set("NEXO_ALLOWED_UDP_PORTS")?;
        if let Some(set) = &allowed_tcp_ports {
            anyhow::ensure!(
                set.contains(random_port_range.0) && set.contains(random_port_range.1),
                "NEXO_RANDOM_PORT_RANGE must be inside NEXO_ALLOWED_TCP_PORTS"
            );
        }
        if let Some(set) = &allowed_udp_ports {
            anyhow::ensure!(
                set.contains(random_port_range.0) && set.contains(random_port_range.1),
                "NEXO_RANDOM_PORT_RANGE must be inside NEXO_ALLOWED_UDP_PORTS"
            );
        }
        Ok(Self {
            bind,
            data_dir,
            web_dir,
            edge_control_url,
            edge_control_secret,
            session_ttl_days,
            cookie_secure,
            agent_image,
            edge_sync_interval_ms: edge_sync_interval_ms.max(50),
            random_port_range,
            allowed_tcp_ports,
            allowed_udp_ports,
        })
    }
}

fn parse_port_range(raw: &str) -> anyhow::Result<(u16, u16)> {
    let spec = PortSet::parse(raw)?;
    let (start, end) = spec.ranges[0];
    anyhow::ensure!(
        spec.ranges.len() == 1,
        "range must be a single a-b interval"
    );
    Ok((start, end))
}

fn parse_optional_port_set(name: &str) -> anyhow::Result<Option<PortSet>> {
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => Ok(Some(PortSet::parse(&raw)?)),
        _ => Ok(None),
    }
}

fn parse_env<T: std::str::FromStr>(name: &str, default: T) -> anyhow::Result<T>
where
    T::Err: std::fmt::Display,
{
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => raw
            .trim()
            .parse::<T>()
            .map_err(|e| anyhow::anyhow!("invalid {name}: {e}")),
        _ => Ok(default),
    }
}

fn parse_env_bool(name: &str, default: bool) -> anyhow::Result<bool> {
    match std::env::var(name) {
        Ok(raw) if !raw.trim().is_empty() => match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            other => anyhow::bail!("invalid {name}: {other}"),
        },
        _ => Ok(default),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_set_parses_ports_and_ranges() {
        let set = PortSet::parse("1883, 8883, 20000-20005").unwrap();
        assert!(set.contains(1883));
        assert!(set.contains(8883));
        assert!(set.contains(20000));
        assert!(set.contains(20005));
        assert!(!set.contains(20006));
        assert!(!set.contains(1884));
        assert_eq!(set.describe(), "1883, 8883, 20000-20005");
        assert!(PortSet::parse("").is_err());
        assert!(PortSet::parse("20005-20000").is_err());
        assert!(PortSet::parse("0").is_err());
        assert!(PortSet::parse("abc").is_err());
    }

    #[test]
    fn port_range_parser_requires_single_interval() {
        assert_eq!(parse_port_range("20000-20050").unwrap(), (20000, 20050));
        assert!(parse_port_range("1883,20000-20050").is_err());
    }
}
