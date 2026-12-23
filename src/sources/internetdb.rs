//! Shodan InternetDB — free, no-key host-exposure context for IPs (`lookup` only).
//!
//! InternetDB is Shodan's unauthenticated fast-lookup endpoint: for a given IP
//! it returns open ports, CPEs, hostnames, tags and known CVEs. Following the
//! Shodan convention, mere exposure is not maliciousness — a host with only
//! open ports emits no observation. An observation is emitted when InternetDB
//! carries an actual badness signal — a compromise-class tag (`malware`,
//! `compromised`, `botnet`, ...) or known vulnerabilities — and the exposure
//! details ride along as context. A 404 (Shodan has no data for the IP) is a
//! normal empty answer.

use super::{Capability, Operation, ThreatSource};
use crate::model::indicator::{IndicatorType, Observation};
use crate::model::request::RawIoc;
use crate::util::{http_client, send_with_retry};
use anyhow::Result;
use async_trait::async_trait;
use log::{debug, warn};
use reqwest::Client;
use serde::Deserialize;

const API: &str = "https://internetdb.shodan.io";

/// Shodan tags that assert compromise rather than mere exposure.
const BAD_TAGS: [&str; 6] = ["malware", "compromised", "botnet", "c2", "spam", "phishing"];

/// Cap the CVE list carried in context so one unpatched box stays readable.
const MAX_VULNS_LISTED: usize = 10;

pub struct InternetDb {
    client: Client,
}

impl InternetDb {
    /// Build an InternetDB client. No API key is required.
    pub fn new() -> Self {
        Self {
            client: http_client(),
        }
    }

    /// Vulnerable-but-not-flagged hosts scale gently with CVE count and stay
    /// below the "actively compromised" band: vulnerable ≠ malicious.
    fn confidence_for(vuln_count: usize, has_bad_tag: bool) -> u8 {
        if has_bad_tag {
            return 75;
        }
        (30 + vuln_count.min(7) * 5) as u8
    }

    fn to_observation(ioc: &RawIoc, ty: &IndicatorType, resp: Resp) -> Option<Observation> {
        let has_bad_tag = resp
            .tags
            .iter()
            .any(|t| BAD_TAGS.contains(&t.to_lowercase().as_str()));
        // Exposure alone (open ports, CPEs) is not a badness verdict.
        if resp.vulns.is_empty() && !has_bad_tag {
            return None;
        }

        let mut obs = Observation::new(
            ioc.value.clone(),
            ty.clone(),
            "InternetDB",
            Self::confidence_for(resp.vulns.len(), has_bad_tag),
        );
        obs.tags = resp.tags;

        let mut ports = resp.ports;
        ports.sort_unstable();
        if !ports.is_empty() {
            let list: Vec<String> = ports.iter().map(u16::to_string).collect();
            obs.context.insert("open_ports".to_string(), list.join(","));
        }
        if !resp.vulns.is_empty() {
            let mut vulns = resp.vulns;
            vulns.sort_unstable();
            let extra = vulns.len().saturating_sub(MAX_VULNS_LISTED);
            vulns.truncate(MAX_VULNS_LISTED);
            let mut listed = vulns.join(",");
            if extra > 0 {
                listed.push_str(&format!(" (+{extra} more)"));
            }
            obs.context.insert("vulns".to_string(), listed);
        }
        if !resp.hostnames.is_empty() {
            obs.context
                .insert("hostnames".to_string(), resp.hostnames.join(","));
        }
        if !resp.cpes.is_empty() {
            obs.context.insert("cpes".to_string(), resp.cpes.join(","));
        }
        Some(obs)
    }
}

impl Default for InternetDb {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Deserialize)]
struct Resp {
    #[serde(default)]
    ports: Vec<u16>,
    #[serde(default)]
    cpes: Vec<String>,
    #[serde(default)]
    hostnames: Vec<String>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    vulns: Vec<String>,
}

#[async_trait]
impl ThreatSource for InternetDb {
    fn name(&self) -> &str {
        "InternetDB"
    }

    fn capabilities(&self) -> Capability {
        Capability {
            ioc_types: vec![IndicatorType::IPv4, IndicatorType::IPv6],
            operations: vec![Operation::Lookup],
        }
    }

    async fn lookup(&self, ioc: &RawIoc, ty: &IndicatorType) -> Result<Vec<Observation>> {
        if !matches!(ty, IndicatorType::IPv4 | IndicatorType::IPv6) {
            return Ok(Vec::new());
        }
        debug!("InternetDB GET {}", ioc.value);

        let http = send_with_retry(self.client.get(format!("{API}/{}", ioc.value))).await?;

        match http.status() {
            s if s.is_success() => {}
            reqwest::StatusCode::NOT_FOUND => {
                // Shodan has no data for this IP — a normal empty answer.
                debug!("InternetDB: {} not found", ioc.value);
                return Ok(Vec::new());
            }
            reqwest::StatusCode::TOO_MANY_REQUESTS => {
                warn!("InternetDB rate limit exceeded");
                return Ok(Vec::new());
            }
            s => {
                warn!("InternetDB HTTP {s}");
                return Ok(Vec::new());
            }
        }

        let resp = http.json::<Resp>().await?;
        Ok(Self::to_observation(ioc, ty, resp).into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(ports: Vec<u16>, tags: Vec<&str>, vulns: Vec<&str>) -> Resp {
        Resp {
            ports,
            cpes: vec!["cpe:/a:openbsd:openssh:8.2".to_string()],
            hostnames: vec!["mail.example.com".to_string()],
            tags: tags.into_iter().map(String::from).collect(),
            vulns: vulns.into_iter().map(String::from).collect(),
        }
    }

    fn ioc() -> RawIoc {
        RawIoc::new("1.2.3.4".to_string())
    }

    #[test]
    fn exposure_alone_emits_no_observation() {
        let clean = resp(vec![443, 22], vec!["cloud"], vec![]);
        assert!(InternetDb::to_observation(&ioc(), &IndicatorType::IPv4, clean).is_none());
    }

    #[test]
    fn compromise_tag_beats_vuln_count() {
        assert_eq!(InternetDb::confidence_for(0, true), 75);
        assert_eq!(InternetDb::confidence_for(1, false), 35);
        assert_eq!(InternetDb::confidence_for(7, false), 65);
        assert_eq!(InternetDb::confidence_for(100, false), 65); // saturates
    }

    #[test]
    fn malware_tag_emits_even_without_vulns() {
        let r = resp(vec![445], vec!["Malware"], vec![]);
        let obs = InternetDb::to_observation(&ioc(), &IndicatorType::IPv4, r).unwrap();
        assert_eq!(obs.confidence, 75);
        assert!(obs.tags.contains(&"Malware".to_string()));
        assert_eq!(
            obs.context.get("open_ports").map(String::as_str),
            Some("445")
        );
    }

    #[test]
    fn vulnerable_host_carries_exposure_context() {
        let r = resp(
            vec![8080, 22],
            vec![],
            vec!["CVE-2024-3400", "CVE-2021-44228"],
        );
        let obs = InternetDb::to_observation(&ioc(), &IndicatorType::IPv4, r).unwrap();
        assert_eq!(obs.confidence, 40);
        assert_eq!(
            obs.context.get("open_ports").map(String::as_str),
            Some("22,8080")
        );
        assert_eq!(
            obs.context.get("vulns").map(String::as_str),
            Some("CVE-2021-44228,CVE-2024-3400")
        );
    }

    #[test]
    fn long_vuln_lists_are_truncated() {
        let cves: Vec<String> = (0..15).map(|i| format!("CVE-2024-{i:04}")).collect();
        let r = resp(vec![80], vec![], cves.iter().map(String::as_str).collect());
        let obs = InternetDb::to_observation(&ioc(), &IndicatorType::IPv4, r).unwrap();
        let vulns = obs.context.get("vulns").unwrap();
        assert!(vulns.ends_with("(+5 more)"));
    }
}
