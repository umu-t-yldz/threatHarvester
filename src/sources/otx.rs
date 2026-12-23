//! AlienVault OTX — enrichment via the indicator "general" endpoint, plus a
//! bulk `feed` built on the pulse "activity" stream.
//!
//! OTX is enrichment-native: given an IOC it returns the pulses (community
//! reports) that reference it. `search` (pulse → per-indicator expansion) is
//! heavier and deferred, so OTX advertises `Lookup` + `Feed` (not `Search`).
//!
//! # Feed
//!
//! `feed(days)` walks `/pulses/activity` (recently created/modified community
//! pulses) newest-first, expanding each pulse's indicators into observations.
//! Community pulses are mixed quality, so feed observations carry a moderate
//! confidence of 50. Each observation's label for trends is the pulse's first
//! `malware_families` entry (via `context["malware"]`); when a pulse names no
//! family, its `tags` become the observation's tags so trends can still label
//! it. Pagination stops at the first page whose pulses all fall outside the
//! `days` window, and is hard-capped at [`MAX_PAGES`] pages / [`MAX_OBS`]
//! observations (truncation is warned, never silent).

use super::{Capability, Operation, ThreatSource};
use crate::model::indicator::{IndicatorType, Observation};
use crate::model::request::RawIoc;
use crate::util::{http_client, send_with_retry};
use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, NaiveDateTime, Utc};
use log::{debug, warn};
use reqwest::Client;
use serde::Deserialize;
use std::env;

/// Hard page cap for the activity stream (50 pulses/page → up to 250 pulses).
const MAX_PAGES: u32 = 5;
/// Hard observation cap for a single feed pull, independent of the page cap:
/// a handful of IOC-dense pulses could otherwise dominate the ranking.
const MAX_OBS: usize = 2000;
/// Activity pulses per page (the endpoint's default/maximum we request).
const PAGE_LIMIT: u32 = 50;

pub struct AlienVaultOTX {
    client: Client,
    api_key: String,
}

impl AlienVaultOTX {
    /// Build from `OTX_API_KEY`; returns `None` if the key is absent/empty.
    pub fn from_env() -> Option<Self> {
        let api_key = env::var("OTX_API_KEY").ok().filter(|k| !k.is_empty())?;
        Some(Self {
            client: http_client(),
            api_key,
        })
    }

    /// The URL path section OTX uses for each indicator type.
    fn section(ty: &IndicatorType) -> Option<&'static str> {
        Some(match ty {
            IndicatorType::IPv4 => "IPv4",
            IndicatorType::IPv6 => "IPv6",
            IndicatorType::Domain => "domain",
            IndicatorType::Url => "url",
            IndicatorType::Md5 | IndicatorType::Sha1 | IndicatorType::Sha256 => "file",
            _ => return None,
        })
    }

    /// More corroborating pulses → higher confidence, saturating.
    fn confidence_for(pulse_count: u32) -> u8 {
        (30 + pulse_count.min(7) * 10).min(100) as u8
    }

    /// Map an OTX indicator `type` string to our [`IndicatorType`]. Returns
    /// `None` for types we don't model (CIDR, mutex, YARA, CVE, …) so callers
    /// skip them rather than smuggling them through as `Other`.
    fn feed_type(t: &str) -> Option<IndicatorType> {
        Some(match t {
            "IPv4" => IndicatorType::IPv4,
            "IPv6" => IndicatorType::IPv6,
            // OTX distinguishes apex `domain` from `hostname`; both are domains to us.
            "domain" | "hostname" => IndicatorType::Domain,
            "URL" | "URI" => IndicatorType::Url,
            "FileHash-MD5" => IndicatorType::Md5,
            "FileHash-SHA1" => IndicatorType::Sha1,
            "FileHash-SHA256" => IndicatorType::Sha256,
            "email" => IndicatorType::Email,
            _ => return None,
        })
    }

    /// Parse an OTX timestamp (`2026-11-04T12:34:56.123456`, sometimes with a
    /// `Z`/offset) into a UTC datetime. OTX stamps are naive-UTC in practice.
    fn parse_ts(ts: &str) -> Option<DateTime<Utc>> {
        // Try RFC3339 first (handles a trailing `Z` or offset if present).
        if let Ok(dt) = DateTime::parse_from_rfc3339(ts) {
            return Some(dt.with_timezone(&Utc));
        }
        // Fall back to naive forms, with and without fractional seconds.
        for fmt in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S"] {
            if let Ok(ndt) = NaiveDateTime::parse_from_str(ts, fmt) {
                return Some(DateTime::from_naive_utc_and_offset(ndt, Utc));
            }
        }
        None
    }

    /// Is `pulse` within the last `days` days of `now`? A pulse with no parsable
    /// `modified`/`created` is kept (we can't prove it's stale), so a feed
    /// without reliable dates degrades to "take everything up to the caps".
    fn pulse_in_window(pulse: &Pulse, now: DateTime<Utc>, days: u32) -> bool {
        let cutoff = now - chrono::Duration::days(days as i64);
        match pulse
            .modified
            .as_deref()
            .or(pulse.created.as_deref())
            .and_then(Self::parse_ts)
        {
            Some(dt) => dt >= cutoff,
            None => true,
        }
    }

    /// Expand one pulse into observations. Pure: no clock, no network — this is
    /// the unit-tested core of the feed mapping.
    ///
    /// The family label (first `malware_families`) lands in `context["malware"]`
    /// so trends can group by it; absent a family, the pulse `tags` become the
    /// observation tags (trends falls back to tags). Unmappable indicator types
    /// are skipped.
    fn pulse_to_observations(pulse: &Pulse) -> Vec<Observation> {
        let malware = pulse
            .malware_families
            .iter()
            .find_map(|m| m.label())
            .map(str::to_string);

        pulse
            .indicators
            .iter()
            .filter_map(|ind| {
                let ty = Self::feed_type(&ind.indicator_type)?;
                let mut obs = Observation::new(
                    ind.indicator.clone(),
                    ty,
                    "AlienVault OTX",
                    // Community pulses are mixed quality — a moderate signal.
                    50,
                );
                // Indicator-level dates when present, else the pulse's.
                obs.first_seen = ind
                    .created
                    .clone()
                    .or_else(|| pulse.created.clone());
                obs.last_seen = pulse.modified.clone().or_else(|| ind.created.clone());

                match &malware {
                    Some(fam) => {
                        obs.context.insert("malware".to_string(), fam.clone());
                    }
                    // No family: fall back to pulse tags so trends can still label it.
                    None => obs.tags = pulse.tags.clone(),
                }
                Some(obs)
            })
            .collect()
    }
}

#[derive(Deserialize)]
struct General {
    pulse_info: Option<PulseInfo>,
}

#[derive(Deserialize)]
struct PulseInfo {
    #[serde(default)]
    count: u32,
    #[serde(default)]
    pulses: Vec<Pulse>,
}

#[derive(Deserialize)]
struct Pulse {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    // Feed-only fields (ignored by `lookup`, which reads only name/tags).
    #[serde(default)]
    created: Option<String>,
    #[serde(default)]
    modified: Option<String>,
    #[serde(default)]
    malware_families: Vec<FamilyName>,
    #[serde(default)]
    indicators: Vec<PulseIndicator>,
}

/// A `malware_families` entry. The activity feed serves plain strings, while
/// the indicator `general` endpoint serves objects (`{id, display_name, ...}`)
/// — accept both so neither endpoint can break the other's deserialization.
#[derive(Deserialize)]
#[serde(untagged)]
enum FamilyName {
    Plain(String),
    Detailed {
        #[serde(default)]
        display_name: Option<String>,
        #[serde(default)]
        id: Option<String>,
    },
}

impl FamilyName {
    /// The human-readable family label, if this entry carries one.
    fn label(&self) -> Option<&str> {
        let s = match self {
            FamilyName::Plain(s) => s.as_str(),
            FamilyName::Detailed { display_name, id } => {
                display_name.as_deref().or(id.as_deref())?
            }
        };
        let s = s.trim();
        (!s.is_empty()).then_some(s)
    }
}

/// One indicator inside an activity pulse.
#[derive(Deserialize)]
struct PulseIndicator {
    indicator: String,
    #[serde(rename = "type", default)]
    indicator_type: String,
    #[serde(default)]
    created: Option<String>,
}

/// The `/pulses/activity` envelope: a page of pulses plus the next-page URL.
#[derive(Deserialize)]
struct Activity {
    #[serde(default)]
    results: Vec<Pulse>,
    #[serde(default)]
    next: Option<String>,
}

#[async_trait]
impl ThreatSource for AlienVaultOTX {
    fn name(&self) -> &str {
        "AlienVault OTX"
    }

    fn capabilities(&self) -> Capability {
        Capability {
            ioc_types: vec![
                IndicatorType::IPv4,
                IndicatorType::IPv6,
                IndicatorType::Domain,
                IndicatorType::Url,
                IndicatorType::Md5,
                IndicatorType::Sha1,
                IndicatorType::Sha256,
            ],
            operations: vec![Operation::Lookup, Operation::Feed],
        }
    }

    async fn feed(&self, days: u32) -> Result<Vec<Observation>> {
        let now = Utc::now();
        let mut out: Vec<Observation> = Vec::new();
        let mut capped = false;

        'pages: for page in 1..=MAX_PAGES {
            let url = format!(
                "https://otx.alienvault.com/api/v1/pulses/activity?limit={PAGE_LIMIT}&page={page}"
            );
            debug!("OTX activity feed: {url}");

            let http =
                send_with_retry(self.client.get(&url).header("X-OTX-API-KEY", &self.api_key))
                    .await?;
            if !http.status().is_success() {
                warn!("OTX activity HTTP {} (page {page})", http.status());
                break;
            }
            let activity: Activity = http.json().await?;
            if activity.results.is_empty() {
                break;
            }

            // A page is "in window" if any of its pulses is; once a whole page
            // falls outside the window we stop (the stream is newest-first).
            let mut page_had_fresh = false;
            for pulse in &activity.results {
                if !Self::pulse_in_window(pulse, now, days) {
                    continue;
                }
                page_had_fresh = true;
                for obs in Self::pulse_to_observations(pulse) {
                    if out.len() >= MAX_OBS {
                        capped = true;
                        break 'pages;
                    }
                    out.push(obs);
                }
            }

            // No fresh pulses on this page and no further pages → done.
            if !page_had_fresh {
                break;
            }
            if activity.next.is_none() {
                break;
            }
        }

        if capped {
            warn!(
                "AlienVault OTX feed: hit the cap of {MAX_OBS} observations; more may exist"
            );
        }
        Ok(out)
    }

    async fn lookup(&self, ioc: &RawIoc, ty: &IndicatorType) -> Result<Vec<Observation>> {
        let Some(section) = Self::section(ty) else {
            return Ok(Vec::new());
        };
        let url = format!(
            "https://otx.alienvault.com/api/v1/indicators/{section}/{}/general",
            ioc.value
        );
        debug!("OTX general lookup: {url}");

        let general: General =
            send_with_retry(self.client.get(&url).header("X-OTX-API-KEY", &self.api_key))
                .await?
                .json()
                .await?;

        let info = match general.pulse_info {
            Some(i) if i.count > 0 => i,
            // No pulses reference this IOC — nothing to assert.
            _ => return Ok(Vec::new()),
        };

        let mut obs = Observation::new(
            ioc.value.clone(),
            ty.clone(),
            "AlienVault OTX",
            Self::confidence_for(info.count),
        );
        obs.context
            .insert("otx_pulse_count".to_string(), info.count.to_string());

        // Surface pulse names and their tags as context tags.
        for p in info.pulses.into_iter().take(10) {
            if let Some(name) = p.name {
                if !obs.tags.contains(&name) {
                    obs.tags.push(name);
                }
            }
            for t in p.tags {
                if !obs.tags.contains(&t) {
                    obs.tags.push(t);
                }
            }
        }

        Ok(vec![obs])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ind(indicator: &str, ty: &str) -> PulseIndicator {
        PulseIndicator {
            indicator: indicator.to_string(),
            indicator_type: ty.to_string(),
            created: Some("2026-11-04T00:00:00".to_string()),
        }
    }

    fn pulse(families: &[&str], tags: &[&str], inds: Vec<PulseIndicator>) -> Pulse {
        Pulse {
            name: Some("Some campaign".to_string()),
            tags: tags.iter().map(|s| s.to_string()).collect(),
            created: Some("2026-11-04T12:00:00.123456".to_string()),
            modified: Some("2026-11-04T13:00:00".to_string()),
            malware_families: families
                .iter()
                .map(|s| FamilyName::Plain(s.to_string()))
                .collect(),
            indicators: inds,
        }
    }

    #[test]
    fn family_objects_from_the_lookup_endpoint_deserialize() {
        // The indicator `general` endpoint serves families as objects, the
        // activity feed as strings — both must parse (regression: the object
        // form used to fail the whole lookup deserialization).
        let json = r#"{"name":"p","malware_families":[{"id":"X","display_name":"PlayPerks","target":null},"Emotet"]}"#;
        let p: Pulse = serde_json::from_str(json).unwrap();
        let labels: Vec<&str> = p.malware_families.iter().filter_map(|f| f.label()).collect();
        assert_eq!(labels, vec!["PlayPerks", "Emotet"]);
        // An object with no display_name falls back to its id.
        let fallback: FamilyName = serde_json::from_str(r#"{"id":"OnlyId"}"#).unwrap();
        assert_eq!(fallback.label(), Some("OnlyId"));
    }

    #[test]
    fn family_lands_in_context_malware() {
        let p = pulse(&["Emotet"], &["banker", "loader"], vec![ind("1.2.3.4", "IPv4")]);
        let obs = AlienVaultOTX::pulse_to_observations(&p);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].context.get("malware").map(String::as_str), Some("Emotet"));
        // With a family, pulse tags are NOT copied onto the observation.
        assert!(obs[0].tags.is_empty());
        assert_eq!(obs[0].confidence, 50);
        assert_eq!(obs[0].source, "AlienVault OTX");
    }

    #[test]
    fn tags_fall_back_when_no_family() {
        let p = pulse(&[], &["phishing", "apt"], vec![ind("evil.com", "domain")]);
        let obs = AlienVaultOTX::pulse_to_observations(&p);
        assert_eq!(obs.len(), 1);
        assert!(!obs[0].context.contains_key("malware"));
        assert_eq!(obs[0].tags, vec!["phishing".to_string(), "apt".to_string()]);
    }

    #[test]
    fn blank_family_entries_are_skipped() {
        // First family is whitespace-only; the real one should win.
        let p = pulse(&["   ", "Qakbot"], &[], vec![ind("abc", "FileHash-MD5")]);
        let obs = AlienVaultOTX::pulse_to_observations(&p);
        assert_eq!(obs[0].context.get("malware").map(String::as_str), Some("Qakbot"));
    }

    #[test]
    fn type_mapping_covers_known_types() {
        assert_eq!(AlienVaultOTX::feed_type("IPv4"), Some(IndicatorType::IPv4));
        assert_eq!(AlienVaultOTX::feed_type("IPv6"), Some(IndicatorType::IPv6));
        assert_eq!(AlienVaultOTX::feed_type("domain"), Some(IndicatorType::Domain));
        // hostname collapses into Domain.
        assert_eq!(AlienVaultOTX::feed_type("hostname"), Some(IndicatorType::Domain));
        assert_eq!(AlienVaultOTX::feed_type("URL"), Some(IndicatorType::Url));
        assert_eq!(AlienVaultOTX::feed_type("FileHash-MD5"), Some(IndicatorType::Md5));
        assert_eq!(AlienVaultOTX::feed_type("FileHash-SHA1"), Some(IndicatorType::Sha1));
        assert_eq!(AlienVaultOTX::feed_type("FileHash-SHA256"), Some(IndicatorType::Sha256));
        assert_eq!(AlienVaultOTX::feed_type("email"), Some(IndicatorType::Email));
    }

    #[test]
    fn unmappable_types_are_skipped() {
        assert_eq!(AlienVaultOTX::feed_type("CIDR"), None);
        assert_eq!(AlienVaultOTX::feed_type("YARA"), None);
        // A pulse mixing one mappable + one unmappable yields exactly one obs.
        let p = pulse(
            &["X"],
            &[],
            vec![ind("1.2.3.4", "IPv4"), ind("rule_x", "YARA")],
        );
        let obs = AlienVaultOTX::pulse_to_observations(&p);
        assert_eq!(obs.len(), 1);
        assert_eq!(obs[0].value, "1.2.3.4");
    }

    #[test]
    fn date_window_filters_stale_pulses() {
        let now = Utc::now();
        let mut fresh = pulse(&["X"], &[], vec![]);
        fresh.modified = Some(
            (now - chrono::Duration::days(1))
                .format("%Y-%m-%dT%H:%M:%S")
                .to_string(),
        );
        assert!(AlienVaultOTX::pulse_in_window(&fresh, now, 7));

        let mut stale = pulse(&["X"], &[], vec![]);
        stale.modified = Some(
            (now - chrono::Duration::days(30))
                .format("%Y-%m-%dT%H:%M:%S")
                .to_string(),
        );
        assert!(!AlienVaultOTX::pulse_in_window(&stale, now, 7));
    }

    #[test]
    fn undated_pulse_is_kept() {
        let mut p = pulse(&["X"], &[], vec![]);
        p.created = None;
        p.modified = None;
        assert!(AlienVaultOTX::pulse_in_window(&p, Utc::now(), 2));
    }

    #[test]
    fn parses_fractional_and_rfc3339_timestamps() {
        assert!(AlienVaultOTX::parse_ts("2026-11-04T12:34:56.123456").is_some());
        assert!(AlienVaultOTX::parse_ts("2026-11-04T12:34:56").is_some());
        assert!(AlienVaultOTX::parse_ts("2026-11-04T12:34:56Z").is_some());
        assert!(AlienVaultOTX::parse_ts("not-a-date").is_none());
    }
}
