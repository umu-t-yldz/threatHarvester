//! crt.sh — certificate-transparency subdomain discovery (no key, `lookup` only).
//!
//! A `lookup` on a domain pivots to the subdomains that have appeared in public
//! Certificate Transparency logs under that domain. This is the "infrastructure
//! pivot" axis: it surfaces adjacent hostnames an actor has stood up, which is
//! valuable for mapping an operation's footprint.
//!
//! IMPORTANT — discovery is not maliciousness. A subdomain showing up in CT logs
//! means only that someone issued a certificate for it; it carries no verdict.
//! Each discovered subdomain is therefore emitted at a deliberately LOW
//! confidence (15) so it adds a weak pivot signal without inflating the parent's
//! or the subdomain's threat score. Analysts pivot from these; they are leads.
//!
//! Each discovered subdomain is emitted as its OWN separate indicator (its
//! `value` differs from the queried apex), with a `SubdomainOf` relationship edge
//! pointing back to the parent domain.

use super::{Capability, Operation, ThreatSource};
use crate::model::indicator::{IndicatorType, Observation};
use crate::model::relationship::{RelationKind, Relationship};
use crate::model::request::RawIoc;
use crate::util::{http_client, send_with_retry};
use anyhow::Result;
use async_trait::async_trait;
use log::{debug, warn};
use reqwest::Client;
use serde::Deserialize;
use std::collections::BTreeMap;

const API: &str = "https://crt.sh/";

/// Discovery is a weak lead, not a verdict — keep it low so it never inflates
/// a consensus score.
const DISCOVERY_CONFIDENCE: u8 = 15;

/// Cap on distinct subdomains emitted per lookup. crt.sh can return thousands of
/// rows for a popular apex; emitting all of them would swamp the result set.
const DEFAULT_CAP: usize = 100;

pub struct CrtSh {
    client: Client,
    cap: usize,
}

impl Default for CrtSh {
    fn default() -> Self {
        Self::new()
    }
}

impl CrtSh {
    pub fn new() -> Self {
        Self {
            client: http_client(),
            cap: DEFAULT_CAP,
        }
    }

    /// Fold raw crt.sh rows into one observation per discovered subdomain.
    ///
    /// Behaviour: split each `name_value` on newlines; lowercase; strip a leading
    /// `*.` wildcard; drop the queried apex itself and anything not ending in
    /// `.<domain>`; dedupe; keep the earliest `not_before` per name as
    /// `first_seen`; cap to `cap` distinct subdomains (warning when truncating).
    fn to_observations(domain: &str, rows: Vec<Row>, cap: usize) -> Vec<Observation> {
        let domain = domain.to_lowercase();
        let suffix = format!(".{domain}");

        // name -> (earliest not_before, issuer) accumulated across all rows.
        let mut acc: BTreeMap<String, (Option<String>, Option<String>)> = BTreeMap::new();

        for row in &rows {
            for raw in row.name_value.split('\n') {
                let name = raw.trim().trim_start_matches("*.").to_lowercase();
                if name.is_empty() {
                    continue;
                }
                // Drop the apex itself and any name outside the queried domain.
                if name == domain || !name.ends_with(&suffix) {
                    continue;
                }
                let entry = acc.entry(name).or_insert((None, None));
                // Keep the lexicographically-earliest ISO timestamp as first_seen
                // (ISO-8601 sorts chronologically).
                if let Some(nb) = &row.not_before {
                    match &entry.0 {
                        Some(cur) if cur.as_str() <= nb.as_str() => {}
                        _ => entry.0 = Some(nb.clone()),
                    }
                }
                if entry.1.is_none() {
                    if let Some(issuer) = &row.issuer_name {
                        if !issuer.is_empty() {
                            entry.1 = Some(issuer.clone());
                        }
                    }
                }
            }
        }

        let total = acc.len();
        // A hit at the cap probably hides more; silent caps read as full coverage.
        super::warn_if_capped("crt.sh", total, cap);

        acc.into_iter()
            .take(cap)
            .map(|(name, (first_seen, issuer))| {
                let mut obs = Observation::new(
                    name.clone(),
                    IndicatorType::Domain,
                    "crt.sh",
                    DISCOVERY_CONFIDENCE,
                );
                obs.first_seen = first_seen;
                obs.tags.push("ct-subdomain".to_string());
                obs.context.insert("parent".to_string(), domain.clone());
                if let Some(issuer) = issuer {
                    obs.context.insert("issuer".to_string(), issuer);
                }
                // Back-edge: the discovered subdomain belongs to the queried apex.
                obs.relationships.push(Relationship::new(
                    name,
                    domain.clone(),
                    RelationKind::SubdomainOf,
                ));
                obs
            })
            .collect()
    }
}

#[derive(Deserialize)]
struct Row {
    #[serde(default)]
    name_value: String,
    #[serde(default)]
    not_before: Option<String>,
    #[serde(default)]
    issuer_name: Option<String>,
}

#[async_trait]
impl ThreatSource for CrtSh {
    fn name(&self) -> &str {
        "crt.sh"
    }

    fn capabilities(&self) -> Capability {
        Capability {
            // A domain lookup pivots to its CT-visible subdomains.
            ioc_types: vec![IndicatorType::Domain],
            operations: vec![Operation::Lookup],
        }
    }

    async fn lookup(&self, ioc: &RawIoc, ty: &IndicatorType) -> Result<Vec<Observation>> {
        if !matches!(ty, IndicatorType::Domain) {
            return Ok(Vec::new());
        }
        debug!("crt.sh CT lookup: {}", ioc.value);

        // `%25.` is URL-encoded `%.` — the SQL wildcard crt.sh matches on.
        // crt.sh (like rdap.org) rejects User-Agent-less requests under load;
        // reqwest sends no UA by default.
        let http = send_with_retry(
            self.client
                .get(API)
                .header(reqwest::header::USER_AGENT, "threat-harvester/0.2")
                .query(&[("q", format!("%.{}", ioc.value)), ("output", "json".into())]),
        )
        .await?;

        match http.status() {
            s if s.is_success() => {}
            reqwest::StatusCode::NOT_FOUND => {
                // No certs seen for this domain — a normal empty answer.
                debug!("crt.sh: no CT entries for {}", ioc.value);
                return Ok(Vec::new());
            }
            reqwest::StatusCode::TOO_MANY_REQUESTS => {
                warn!("crt.sh rate limited");
                return Ok(Vec::new());
            }
            s => {
                // crt.sh is a Postgres frontend and 5xx's under load; treat any
                // non-success as empty per house convention.
                warn!("crt.sh HTTP {s}");
                return Ok(Vec::new());
            }
        }

        // An empty/whitespace body (crt.sh sometimes returns nothing) is not JSON.
        let body = http.text().await?;
        if body.trim().is_empty() {
            return Ok(Vec::new());
        }
        let rows: Vec<Row> = match serde_json::from_str(&body) {
            Ok(rows) => rows,
            Err(e) => {
                warn!("crt.sh: could not parse response: {e}");
                return Ok(Vec::new());
            }
        };
        Ok(Self::to_observations(&ioc.value, rows, self.cap))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(name_value: &str, not_before: Option<&str>, issuer: Option<&str>) -> Row {
        Row {
            name_value: name_value.to_string(),
            not_before: not_before.map(String::from),
            issuer_name: issuer.map(String::from),
        }
    }

    #[test]
    fn splits_multiline_strips_wildcards_and_drops_apex_and_foreign() {
        let rows = vec![
            // Multi-line name_value with a wildcard, the apex, and a foreign name.
            row(
                "a.example.com\n*.b.example.com\nexample.com\nevil.org",
                Some("2026-01-01T00:00:00"),
                Some("Let's Encrypt"),
            ),
        ];
        let obs = CrtSh::to_observations("example.com", rows, 100);
        let names: Vec<&str> = obs.iter().map(|o| o.value.as_str()).collect();
        // apex dropped, foreign dropped, wildcard stripped, subdomains kept.
        assert!(names.contains(&"a.example.com"));
        assert!(names.contains(&"b.example.com"));
        assert!(!names.contains(&"example.com"));
        assert!(!names.contains(&"evil.org"));
        assert_eq!(obs.len(), 2);
    }

    #[test]
    fn dedupes_across_rows_and_keeps_earliest_first_seen() {
        let rows = vec![
            row("a.example.com", Some("2026-05-01T00:00:00"), Some("CA-B")),
            row("a.example.com", Some("2026-01-01T00:00:00"), Some("CA-A")),
            row("A.EXAMPLE.COM", Some("2026-09-01T00:00:00"), None),
        ];
        let obs = CrtSh::to_observations("example.com", rows, 100);
        assert_eq!(obs.len(), 1, "case-insensitive dedupe to one subdomain");
        assert_eq!(obs[0].first_seen.as_deref(), Some("2026-01-01T00:00:00"));
    }

    #[test]
    fn caps_and_warns_on_truncation() {
        let rows: Vec<Row> = (0..10)
            .map(|i| row(&format!("s{i}.example.com"), None, None))
            .collect();
        let obs = CrtSh::to_observations("example.com", rows, 3);
        assert_eq!(obs.len(), 3);
    }

    #[test]
    fn observation_shape_has_confidence_tag_parent_and_backedge() {
        let rows = vec![row(
            "login.example.com",
            Some("2026-03-01T00:00:00"),
            Some("DigiCert"),
        )];
        let obs = CrtSh::to_observations("example.com", rows, 100);
        assert_eq!(obs.len(), 1);
        let o = &obs[0];
        assert_eq!(o.value, "login.example.com");
        assert_eq!(o.indicator_type, IndicatorType::Domain);
        assert_eq!(o.confidence, DISCOVERY_CONFIDENCE);
        assert!(o.tags.contains(&"ct-subdomain".to_string()));
        assert_eq!(o.context.get("parent").map(String::as_str), Some("example.com"));
        assert_eq!(o.context.get("issuer").map(String::as_str), Some("DigiCert"));
        assert_eq!(o.first_seen.as_deref(), Some("2026-03-01T00:00:00"));
        // Back-edge: subdomain -> parent as SubdomainOf.
        assert_eq!(o.relationships.len(), 1);
        let edge = &o.relationships[0];
        assert_eq!(edge.source_value, "login.example.com");
        assert_eq!(edge.target_value, "example.com");
        assert_eq!(edge.kind, RelationKind::SubdomainOf);
    }

    #[test]
    fn uppercase_query_domain_is_normalized() {
        let rows = vec![row("a.Example.com", None, None)];
        let obs = CrtSh::to_observations("Example.COM", rows, 100);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].value, "a.example.com");
        assert_eq!(obs[0].context.get("parent").map(String::as_str), Some("example.com"));
    }
}
