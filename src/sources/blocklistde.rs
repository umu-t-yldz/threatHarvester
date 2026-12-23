//! blocklist.de — free, no-key feed of recently-reporting attacker IPs.
//!
//! blocklist.de aggregates abuse reports from fail2ban-style sensors and
//! publishes per-service plain-text lists (one IP per line) at
//! `https://lists.blocklist.de/lists/<service>.txt`, refreshed every ~30
//! minutes. Each list covers a **fixed ~48-hour window** of recent attackers.
//!
//! # Fixed window
//!
//! Because the lists themselves are pinned to roughly the last 48 hours, the
//! `days` parameter of [`feed`](ThreatSource::feed) **cannot** shrink or widen
//! the lookback — it is accepted for trait conformance and ignored. We debug-log
//! when `days != 2` so an operator who expected a 7-day pull understands why the
//! coverage looks like two days.
//!
//! # Feed-only
//!
//! blocklist.de exposes a per-IP lookup over `api.blocklist.de` that is slow and
//! historically unreliable, so this source advertises **`Feed` only** (no
//! `Lookup`). Every entry becomes an [`Observation`] (IPv4, or IPv6 when a list
//! line is a v6 address) tagged `<service>-attacks`, at a modest confidence of
//! 40 — these are automated reports of attacker IPs, strong as a volume signal
//! but individually unverified. IPs appearing on several service lists are
//! deduped into a single observation carrying every matching service tag, so
//! trends counts each IP once.

use super::{Capability, Operation, ThreatSource};
use crate::model::indicator::{IndicatorType, Observation};
use crate::util::{http_client, send_with_retry};
use anyhow::Result;
use async_trait::async_trait;
use log::{debug, warn};
use reqwest::Client;
use std::collections::BTreeMap;
use std::net::IpAddr;

/// The curated subset of service lists we pull. Broad enough to surface the
/// dominant attack categories without drowning trends in blocklist.de volume.
const SERVICES: &[&str] = &["ssh", "mail", "apache", "bots", "bruteforcelogin"];

/// Per-list cap. The big lists (ssh, bots) can run to tens of thousands of IPs;
/// keep each one bounded so a single service can't dominate the ranking. We
/// warn when a list is truncated so a silent cap never reads as full coverage.
const PER_LIST_CAP: usize = 5000;

/// Confidence for a blocklist.de entry: an automated attacker report — a useful
/// volume signal, but individually unverified.
const CONFIDENCE: u8 = 40;

/// The window blocklist.de lists actually cover, in days (~48 hours).
const FIXED_WINDOW_DAYS: u32 = 2;

pub struct BlocklistDe {
    client: Client,
}

impl Default for BlocklistDe {
    fn default() -> Self {
        Self::new()
    }
}

impl BlocklistDe {
    pub fn new() -> Self {
        Self {
            client: http_client(),
        }
    }

    fn list_url(service: &str) -> String {
        format!("https://lists.blocklist.de/lists/{service}.txt")
    }

    /// Parse a single list line into a classified IP. Returns `None` for blank
    /// lines, `#` comments, and anything that isn't a bare IP address.
    fn parse_line(line: &str) -> Option<(String, IndicatorType)> {
        let s = line.trim();
        if s.is_empty() || s.starts_with('#') {
            return None;
        }
        match s.parse::<IpAddr>() {
            Ok(IpAddr::V4(_)) => Some((s.to_string(), IndicatorType::IPv4)),
            Ok(IpAddr::V6(_)) => Some((s.to_string(), IndicatorType::IPv6)),
            Err(_) => None,
        }
    }

    /// Merge the parsed, per-service line sets into deduped observations.
    ///
    /// `lists` is `(service, body)` pairs. An IP seen in multiple services
    /// becomes one observation whose tags are every `<service>-attacks` it hit,
    /// in first-seen service order. Each service is independently capped at
    /// [`PER_LIST_CAP`] lines; truncation is warned.
    ///
    /// Pure: no network — this is the unit-tested core of the feed.
    fn observations_from_lists(lists: &[(&str, String)]) -> Vec<Observation> {
        // Preserve first-encounter order of IPs so output is stable/testable.
        let mut order: Vec<String> = Vec::new();
        let mut by_ip: BTreeMap<String, (IndicatorType, Vec<String>)> = BTreeMap::new();

        for (service, body) in lists {
            let tag = format!("{service}-attacks");
            let mut kept = 0usize;
            for line in body.lines() {
                if kept >= PER_LIST_CAP {
                    warn!(
                        "blocklist.de '{service}' list hit the cap of {PER_LIST_CAP} IPs; more may exist"
                    );
                    break;
                }
                let Some((ip, ty)) = Self::parse_line(line) else {
                    continue;
                };
                kept += 1;
                let entry = by_ip.entry(ip.clone()).or_insert_with(|| {
                    order.push(ip.clone());
                    (ty, Vec::new())
                });
                if !entry.1.contains(&tag) {
                    entry.1.push(tag.clone());
                }
            }
        }

        order
            .into_iter()
            .map(|ip| {
                let (ty, tags) = by_ip.remove(&ip).expect("ip was inserted in order");
                let mut obs = Observation::new(ip, ty, "blocklist.de", CONFIDENCE);
                obs.tags = tags;
                obs
            })
            .collect()
    }

    /// Fetch one service list body, or `None` on any HTTP/transport failure
    /// (a single flaky list shouldn't sink the whole feed).
    async fn fetch_list(&self, service: &str) -> Option<String> {
        let url = Self::list_url(service);
        debug!("blocklist.de GET {url}");
        let http = match send_with_retry(self.client.get(&url)).await {
            Ok(r) => r,
            Err(e) => {
                warn!("blocklist.de '{service}' request failed: {e}");
                return None;
            }
        };
        if !http.status().is_success() {
            warn!("blocklist.de '{service}' HTTP {}", http.status());
            return None;
        }
        match http.text().await {
            Ok(body) => Some(body),
            Err(e) => {
                warn!("blocklist.de '{service}' body read failed: {e}");
                None
            }
        }
    }
}

#[async_trait]
impl ThreatSource for BlocklistDe {
    fn name(&self) -> &str {
        "blocklist.de"
    }

    fn capabilities(&self) -> Capability {
        Capability {
            ioc_types: vec![IndicatorType::IPv4, IndicatorType::IPv6],
            operations: vec![Operation::Feed],
        }
    }

    async fn feed(&self, days: u32) -> Result<Vec<Observation>> {
        if days != FIXED_WINDOW_DAYS {
            debug!(
                "blocklist.de: requested {days}d window ignored — lists are pinned to a fixed ~48h ({FIXED_WINDOW_DAYS}d) lookback"
            );
        }

        // Fetch the curated lists concurrently; drop any that failed.
        let bodies = futures::future::join_all(
            SERVICES.iter().map(|svc| async move {
                self.fetch_list(svc).await.map(|body| (*svc, body))
            }),
        )
        .await;

        let lists: Vec<(&str, String)> = bodies.into_iter().flatten().collect();
        Ok(Self::observations_from_lists(&lists))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ipv4_and_skips_junk() {
        assert_eq!(
            BlocklistDe::parse_line("1.2.3.4"),
            Some(("1.2.3.4".to_string(), IndicatorType::IPv4))
        );
        // Surrounding whitespace is tolerated.
        assert_eq!(
            BlocklistDe::parse_line("  8.8.8.8  "),
            Some(("8.8.8.8".to_string(), IndicatorType::IPv4))
        );
        assert_eq!(BlocklistDe::parse_line(""), None);
        assert_eq!(BlocklistDe::parse_line("   "), None);
        assert_eq!(BlocklistDe::parse_line("# a comment"), None);
        assert_eq!(BlocklistDe::parse_line("not.an.ip"), None);
        // A trailing token (e.g. a stray port/comment) makes it non-parseable.
        assert_eq!(BlocklistDe::parse_line("1.2.3.4 foo"), None);
    }

    #[test]
    fn maps_ipv6_lines() {
        let (ip, ty) = BlocklistDe::parse_line("2001:db8::1").unwrap();
        assert_eq!(ip, "2001:db8::1");
        assert_eq!(ty, IndicatorType::IPv6);
    }

    #[test]
    fn single_list_builds_tagged_observations() {
        let lists = vec![("ssh", "1.1.1.1\n2.2.2.2\n# skip\n".to_string())];
        let obs = BlocklistDe::observations_from_lists(&lists);
        assert_eq!(obs.len(), 2);
        assert_eq!(obs[0].value, "1.1.1.1");
        assert_eq!(obs[0].tags, vec!["ssh-attacks".to_string()]);
        assert_eq!(obs[0].source, "blocklist.de");
        assert_eq!(obs[0].confidence, 40);
        assert_eq!(obs[0].indicator_type, IndicatorType::IPv4);
    }

    #[test]
    fn dedupes_across_lists_and_merges_tags() {
        let lists = vec![
            ("ssh", "1.1.1.1\n2.2.2.2\n".to_string()),
            ("mail", "2.2.2.2\n3.3.3.3\n".to_string()),
        ];
        let obs = BlocklistDe::observations_from_lists(&lists);
        // 1.1.1.1, 2.2.2.2, 3.3.3.3 — three distinct IPs.
        assert_eq!(obs.len(), 3);
        let shared = obs.iter().find(|o| o.value == "2.2.2.2").unwrap();
        assert_eq!(
            shared.tags,
            vec!["ssh-attacks".to_string(), "mail-attacks".to_string()]
        );
        // A tag is never duplicated even if the IP recurs within one list.
        let again = vec![("ssh", "9.9.9.9\n9.9.9.9\n".to_string())];
        let o2 = BlocklistDe::observations_from_lists(&again);
        assert_eq!(o2.len(), 1);
        assert_eq!(o2[0].tags, vec!["ssh-attacks".to_string()]);
    }

    #[test]
    fn per_list_cap_truncates() {
        // One more than the cap: only PER_LIST_CAP survive.
        let mut body = String::new();
        for i in 0..(PER_LIST_CAP + 50) {
            // Walk a /8 to keep every line a distinct valid IPv4.
            let a = 10 + (i / 65536);
            let b = (i / 256) % 256;
            let c = i % 256;
            body.push_str(&format!("{a}.{b}.{c}.1\n"));
        }
        let lists = vec![("bots", body)];
        let obs = BlocklistDe::observations_from_lists(&lists);
        assert_eq!(obs.len(), PER_LIST_CAP);
    }
}
