//! RDAP — registration data for domains and IPs (no key, `lookup` only).
//!
//! RDAP is the structured successor to WHOIS. `rdap.org` is a thin aggregator
//! that 302-redirects to the authoritative registry for the queried object;
//! reqwest follows redirects by default (and [`http_client`] does not disable
//! them), so a single GET resolves end-to-end.
//!
//! EMIT POLICY — registration data is CONTEXT, not a verdict. Who registered a
//! domain and when does not by itself make it malicious, so the baseline
//! observation is emitted at confidence 0 (a non-assertion that carries context
//! without moving the consensus score). The ONE registration fact that is a real
//! signal is youth: domains registered within the last 30 days correlate
//! strongly with phishing/malware infrastructure (actors burn fresh domains), so
//! a newly-registered domain is bumped to confidence 35 and tagged
//! `newly-registered`. IP lookups are always pure context (confidence 0).

use super::{Capability, Operation, ThreatSource};
use crate::model::indicator::{IndicatorType, Observation};
use crate::model::request::RawIoc;
use crate::util::{http_client, send_with_retry};
use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use log::{debug, warn};
use reqwest::Client;
use serde::Deserialize;
use serde_json::Value;

const API: &str = "https://rdap.org";

/// A domain registered within this many days is treated as a weak signal.
const YOUNG_DAYS: i64 = 30;
/// Confidence for a newly-registered domain (a correlation, not a verdict).
const YOUNG_CONFIDENCE: u8 = 35;

pub struct Rdap {
    client: Client,
}

impl Default for Rdap {
    fn default() -> Self {
        Self::new()
    }
}

impl Rdap {
    pub fn new() -> Self {
        Self {
            client: http_client(),
        }
    }

    /// Build the domain observation. `now` is injected so age logic is testable.
    ///
    /// Confidence 0 (context-only) unless the registration event is within the
    /// last `YOUNG_DAYS`, in which case 35 + `newly-registered`. If no
    /// registration date parses, falls back to context-only with no age logic.
    fn domain_observation(value: &str, resp: DomainResp, now: DateTime<Utc>) -> Observation {
        let registration = resp
            .events
            .iter()
            .find(|e| e.event_action.as_deref() == Some("registration"))
            .and_then(|e| e.event_date.as_deref());

        let parsed = registration.and_then(parse_rdap_date);
        let is_young = parsed
            .map(|created| now.signed_duration_since(created) < Duration::days(YOUNG_DAYS))
            .unwrap_or(false);

        let confidence = if is_young { YOUNG_CONFIDENCE } else { 0 };
        let mut obs = Observation::new(value, IndicatorType::Domain, "RDAP", confidence);
        if is_young {
            obs.tags.push("newly-registered".to_string());
        }
        if let Some(created) = registration {
            obs.context.insert("created".to_string(), created.to_string());
            obs.first_seen = Some(created.to_string());
        }
        if let Some(registrar) = resp.registrar_name() {
            obs.context.insert("registrar".to_string(), registrar);
        }
        obs
    }

    /// Build the IP observation — always pure context at confidence 0.
    fn ip_observation(value: &str, ty: &IndicatorType, resp: IpResp) -> Observation {
        let mut obs = Observation::new(value, ty.clone(), "RDAP", 0);
        if let Some(name) = resp.name.filter(|n| !n.is_empty()) {
            obs.context.insert("netname".to_string(), name);
        }
        if let Some(country) = resp.country.filter(|c| !c.is_empty()) {
            obs.context.insert("country".to_string(), country);
        }
        obs
    }
}

/// Parse an RDAP event date (RFC-3339, usually with a `Z`/offset) to UTC.
fn parse_rdap_date(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

#[derive(Deserialize, Default)]
struct DomainResp {
    #[serde(default)]
    events: Vec<Event>,
    #[serde(default)]
    entities: Vec<Entity>,
}

impl DomainResp {
    /// Extract the registrar's display name from its entity's vcardArray.
    ///
    /// vcardArray shape: `["vcard", [["version",{},"text","4.0"],
    /// ["fn",{},"text","GoDaddy.com, LLC"], ...]]`. We defensively hunt for the
    /// `"fn"` property and fall back to the entity `handle`.
    fn registrar_name(&self) -> Option<String> {
        let registrar = self.entities.iter().find(|e| {
            e.roles
                .iter()
                .any(|r| r.eq_ignore_ascii_case("registrar"))
        })?;
        vcard_fn(&registrar.vcard_array)
            .or_else(|| registrar.handle.clone())
            .filter(|s| !s.is_empty())
    }
}

#[derive(Deserialize, Default)]
struct Event {
    #[serde(rename = "eventAction", default)]
    event_action: Option<String>,
    #[serde(rename = "eventDate", default)]
    event_date: Option<String>,
}

#[derive(Deserialize, Default)]
struct Entity {
    #[serde(default)]
    roles: Vec<String>,
    #[serde(default)]
    handle: Option<String>,
    #[serde(rename = "vcardArray", default)]
    vcard_array: Option<Value>,
}

#[derive(Deserialize, Default)]
struct IpResp {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    country: Option<String>,
}

/// Dig the `"fn"` value out of a vcardArray defensively.
///
/// Structure: `["vcard", [ [prop, params, type, value], ... ]]`. Each inner
/// property is a 4-element array; we want the one whose first element is `"fn"`
/// and return its 4th element (the value) if it is a string.
fn vcard_fn(vcard: &Option<Value>) -> Option<String> {
    let arr = vcard.as_ref()?.as_array()?;
    // Element [1] is the array of properties.
    let props = arr.get(1)?.as_array()?;
    for prop in props {
        let fields = prop.as_array()?;
        if fields.first().and_then(Value::as_str) == Some("fn") {
            if let Some(name) = fields.get(3).and_then(Value::as_str) {
                return Some(name.to_string());
            }
        }
    }
    None
}

#[async_trait]
impl ThreatSource for Rdap {
    fn name(&self) -> &str {
        "RDAP"
    }

    fn capabilities(&self) -> Capability {
        Capability {
            ioc_types: vec![
                IndicatorType::Domain,
                IndicatorType::IPv4,
                IndicatorType::IPv6,
            ],
            operations: vec![Operation::Lookup],
        }
    }

    async fn lookup(&self, ioc: &RawIoc, ty: &IndicatorType) -> Result<Vec<Observation>> {
        let path = match ty {
            IndicatorType::Domain => format!("{API}/domain/{}", ioc.value),
            IndicatorType::IPv4 | IndicatorType::IPv6 => format!("{API}/ip/{}", ioc.value),
            _ => return Ok(Vec::new()),
        };
        debug!("RDAP GET {path}");

        // rdap.org (and registry endpoints behind its redirects) return 403 to
        // requests without a User-Agent; reqwest sends none by default.
        let http = send_with_retry(
            self.client
                .get(&path)
                .header(reqwest::header::USER_AGENT, "threat-harvester/0.2"),
        )
        .await?;
        match http.status() {
            s if s.is_success() => {}
            reqwest::StatusCode::NOT_FOUND => {
                // Unregistered / unknown is a normal empty answer.
                debug!("RDAP: {} not found", ioc.value);
                return Ok(Vec::new());
            }
            reqwest::StatusCode::TOO_MANY_REQUESTS => {
                warn!("RDAP rate limited");
                return Ok(Vec::new());
            }
            s => {
                warn!("RDAP HTTP {s}");
                return Ok(Vec::new());
            }
        }

        match ty {
            IndicatorType::Domain => {
                let resp = http.json::<DomainResp>().await?;
                Ok(vec![Self::domain_observation(&ioc.value, resp, Utc::now())])
            }
            _ => {
                let resp = http.json::<IpResp>().await?;
                Ok(vec![Self::ip_observation(&ioc.value, ty, resp)])
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn now() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-11-05T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    /// A realistic registrar entity with a vcardArray.
    fn godaddy_entity() -> Entity {
        let vcard = json!([
            "vcard",
            [
                ["version", {}, "text", "4.0"],
                ["fn", {}, "text", "GoDaddy.com, LLC"]
            ]
        ]);
        Entity {
            roles: vec!["registrar".to_string()],
            handle: Some("146".to_string()),
            vcard_array: Some(vcard),
        }
    }

    fn domain_resp(registration: Option<&str>, entity: Option<Entity>) -> DomainResp {
        let mut events = Vec::new();
        if let Some(date) = registration {
            events.push(Event {
                event_action: Some("registration".to_string()),
                event_date: Some(date.to_string()),
            });
        }
        DomainResp {
            events,
            entities: entity.into_iter().collect(),
        }
    }

    #[test]
    fn young_domain_is_flagged_newly_registered() {
        // Registered 10 days before `now`.
        let resp = domain_resp(Some("2026-10-26T12:00:00Z"), Some(godaddy_entity()));
        let obs = Rdap::domain_observation("fresh.example", resp, now());
        assert_eq!(obs.confidence, YOUNG_CONFIDENCE);
        assert!(obs.tags.contains(&"newly-registered".to_string()));
        assert_eq!(
            obs.context.get("registrar").map(String::as_str),
            Some("GoDaddy.com, LLC")
        );
        assert_eq!(
            obs.context.get("created").map(String::as_str),
            Some("2026-10-26T12:00:00Z")
        );
    }

    #[test]
    fn old_domain_is_context_only_at_confidence_zero() {
        // Registered well over a year ago.
        let resp = domain_resp(Some("2020-01-01T00:00:00Z"), Some(godaddy_entity()));
        let obs = Rdap::domain_observation("old.example", resp, now());
        assert_eq!(obs.confidence, 0);
        assert!(!obs.tags.contains(&"newly-registered".to_string()));
        // Context is still carried.
        assert_eq!(
            obs.context.get("registrar").map(String::as_str),
            Some("GoDaddy.com, LLC")
        );
    }

    #[test]
    fn exactly_thirty_days_is_not_young() {
        // 30 days is the boundary; strictly-less-than keeps this old.
        let resp = domain_resp(Some("2026-10-06T00:00:00Z"), None);
        let obs = Rdap::domain_observation("edge.example", resp, now());
        assert_eq!(obs.confidence, 0);
    }

    #[test]
    fn missing_registration_date_falls_back_to_context_only() {
        let resp = domain_resp(None, Some(godaddy_entity()));
        let obs = Rdap::domain_observation("nodate.example", resp, now());
        assert_eq!(obs.confidence, 0);
        assert!(obs.tags.is_empty());
        assert!(!obs.context.contains_key("created"));
        assert_eq!(
            obs.context.get("registrar").map(String::as_str),
            Some("GoDaddy.com, LLC")
        );
    }

    #[test]
    fn registrar_falls_back_to_handle_without_fn() {
        let entity = Entity {
            roles: vec!["registrar".to_string()],
            handle: Some("REG-123".to_string()),
            vcard_array: None,
        };
        let resp = domain_resp(Some("2020-01-01T00:00:00Z"), Some(entity));
        let obs = Rdap::domain_observation("x.example", resp, now());
        assert_eq!(
            obs.context.get("registrar").map(String::as_str),
            Some("REG-123")
        );
    }

    #[test]
    fn ip_observation_carries_netname_and_country_at_zero() {
        let resp = IpResp {
            name: Some("CLOUDFLARENET".to_string()),
            country: Some("US".to_string()),
        };
        let obs = Rdap::ip_observation("1.1.1.1", &IndicatorType::IPv4, resp);
        assert_eq!(obs.confidence, 0);
        assert_eq!(obs.indicator_type, IndicatorType::IPv4);
        assert_eq!(
            obs.context.get("netname").map(String::as_str),
            Some("CLOUDFLARENET")
        );
        assert_eq!(obs.context.get("country").map(String::as_str), Some("US"));
    }

    #[test]
    fn vcard_fn_extracts_display_name() {
        let vcard = json!([
            "vcard",
            [
                ["version", {}, "text", "4.0"],
                ["fn", {}, "text", "NameCheap, Inc."]
            ]
        ]);
        assert_eq!(vcard_fn(&Some(vcard)).as_deref(), Some("NameCheap, Inc."));
        assert_eq!(vcard_fn(&None), None);
    }
}
