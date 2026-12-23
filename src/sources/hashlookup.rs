//! CIRCL hashlookup — free, no-key hash reputation for MD5/SHA1/SHA256 (`lookup` only).
//!
//! Unlike every other source here (all blacklists answering "is this bad?"),
//! CIRCL hashlookup is primarily a *known-good* oracle: it reports whether a
//! hash appears in NSRL and other curated known-good software sets. That is a
//! new axis — an allowlist signal — and it must not inflate the threat score.
//!
//! A high `hashlookup:trust` entry with no malicious flag is emitted at
//! **confidence 0**, tagged `known-good`, carrying `trust` / `source` /
//! `filename` context. The aggregator retains confidence-0 observations
//! (grouped for provenance, tags/context unioned) but they contribute 0 to the
//! consensus score, so the known-good fact surfaces as context without lowering
//! *or* raising the verdict. An explicitly `KnownMalicious` entry is a real bad
//! signal and maps to confidence 50, tagged `known-malicious`. Anything
//! ambiguous (unknown, or known-good only at low trust) emits nothing.

use super::{Capability, Operation, ThreatSource};
use crate::model::indicator::{IndicatorType, Observation};
use crate::model::request::RawIoc;
use crate::util::{http_client, send_with_retry};
use anyhow::Result;
use async_trait::async_trait;
use log::{debug, warn};
use reqwest::Client;
use serde::Deserialize;

const API: &str = "https://hashlookup.circl.lu/lookup";
/// Trust at/above this threshold (0-100 scale) is treated as a known-good vote.
const TRUST_KNOWN_GOOD: u64 = 50;
/// A confirmed-malicious hash is a modest positive signal, in line with the
/// codebase's mid-range bands (cf. GreyNoise "suspicious" = 45).
const MALICIOUS_CONFIDENCE: u8 = 50;

pub struct HashLookup {
    client: Client,
}

impl HashLookup {
    /// No-key source: always constructable.
    pub fn new() -> Self {
        Self {
            client: http_client(),
        }
    }

    /// The URL path segment for a hash indicator type, if supported.
    fn path_segment(ty: &IndicatorType) -> Option<&'static str> {
        match ty {
            IndicatorType::Md5 => Some("md5"),
            IndicatorType::Sha1 => Some("sha1"),
            IndicatorType::Sha256 => Some("sha256"),
            _ => None,
        }
    }

    fn to_observation(ioc: &RawIoc, ty: &IndicatorType, data: Entry) -> Option<Observation> {
        // An explicit malicious flag is a real bad signal — surface it.
        if data.known_malicious {
            let mut obs = Observation::new(
                ioc.value.clone(),
                ty.clone(),
                "CIRCL hashlookup",
                MALICIOUS_CONFIDENCE,
            );
            obs.tags.push("known-malicious".to_string());
            Self::enrich(&mut obs, &data);
            return Some(obs);
        }

        // Otherwise only a high-trust known-good entry is actionable. Confidence 0
        // means it is retained as allowlist context but never inflates the score.
        if data.trust.is_some_and(|t| t >= TRUST_KNOWN_GOOD) {
            let mut obs = Observation::new(ioc.value.clone(), ty.clone(), "CIRCL hashlookup", 0);
            obs.tags.push("known-good".to_string());
            Self::enrich(&mut obs, &data);
            return Some(obs);
        }

        // Unknown or low-trust: nothing worth asserting.
        None
    }

    /// Attach the descriptive fields that hashlookup provides, when present.
    fn enrich(obs: &mut Observation, data: &Entry) {
        if let Some(trust) = data.trust {
            obs.context.insert("trust".to_string(), trust.to_string());
        }
        if let Some(source) = data.best_source() {
            obs.context.insert("source".to_string(), source);
        }
        if let Some(name) = data.file_name.as_ref().filter(|n| !n.is_empty()) {
            obs.context.insert("filename".to_string(), name.clone());
        }
        if let Some(size) = data.file_size.as_ref().filter(|s| !s.is_empty()) {
            obs.context.insert("filesize".to_string(), size.clone());
        }
    }
}

impl Default for HashLookup {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Deserialize)]
struct Entry {
    #[serde(rename = "FileName", default)]
    file_name: Option<String>,
    #[serde(rename = "FileSize", default)]
    file_size: Option<String>,
    /// Single origin set (older/simpler entries).
    #[serde(rename = "source", default)]
    source: Option<String>,
    /// Multiple origin sets (richer entries).
    #[serde(rename = "sources", default)]
    sources: Vec<String>,
    #[serde(rename = "hashlookup:trust", default)]
    trust: Option<u64>,
    #[serde(rename = "KnownMalicious", default, deserialize_with = "truthy")]
    known_malicious: bool,
}

impl Entry {
    /// A single human-readable origin string from either `source` or `sources`.
    fn best_source(&self) -> Option<String> {
        if let Some(s) = self.source.as_ref().filter(|s| !s.is_empty()) {
            return Some(s.clone());
        }
        if !self.sources.is_empty() {
            return Some(self.sources.join(", "));
        }
        None
    }
}

/// `KnownMalicious` is reported inconsistently (bool, or a string/count). Treat
/// any non-empty, non-"false", non-zero value as true.
fn truthy<'de, D>(de: D) -> std::result::Result<bool, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Truthy {
        Bool(bool),
        Int(i64),
        Str(String),
    }
    Ok(match Option::<Truthy>::deserialize(de)? {
        Some(Truthy::Bool(b)) => b,
        Some(Truthy::Int(n)) => n != 0,
        Some(Truthy::Str(s)) => {
            let s = s.trim().to_lowercase();
            !s.is_empty() && s != "false" && s != "0" && s != "no"
        }
        None => false,
    })
}

#[async_trait]
impl ThreatSource for HashLookup {
    fn name(&self) -> &str {
        "CIRCL hashlookup"
    }

    fn capabilities(&self) -> Capability {
        Capability {
            ioc_types: vec![
                IndicatorType::Md5,
                IndicatorType::Sha1,
                IndicatorType::Sha256,
            ],
            operations: vec![Operation::Lookup],
        }
    }

    async fn lookup(&self, ioc: &RawIoc, ty: &IndicatorType) -> Result<Vec<Observation>> {
        let Some(segment) = Self::path_segment(ty) else {
            return Ok(Vec::new());
        };
        debug!("CIRCL hashlookup GET {segment}/{}", ioc.value);

        let http = send_with_retry(
            self.client
                .get(format!("{API}/{segment}/{}", ioc.value))
                .header("Accept", "application/json"),
        )
        .await?;

        match http.status() {
            s if s.is_success() => {}
            reqwest::StatusCode::NOT_FOUND => {
                // Hash not in hashlookup — a normal empty answer (not known-good
                // nor known-bad, just unseen).
                debug!("CIRCL hashlookup: {} not known", ioc.value);
                return Ok(Vec::new());
            }
            reqwest::StatusCode::TOO_MANY_REQUESTS => {
                warn!("CIRCL hashlookup rate limited");
                return Ok(Vec::new());
            }
            s => {
                warn!("CIRCL hashlookup HTTP {s}");
                return Ok(Vec::new());
            }
        }

        let data = http.json::<Entry>().await?;
        Ok(Self::to_observation(ioc, ty, data).into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ioc() -> RawIoc {
        RawIoc::new("d41d8cd98f00b204e9800998ecf8427e".to_string())
    }

    fn entry() -> Entry {
        Entry {
            file_name: None,
            file_size: None,
            source: None,
            sources: Vec::new(),
            trust: None,
            known_malicious: false,
        }
    }

    #[test]
    fn known_good_high_trust_is_confidence_zero_context() {
        let mut data = entry();
        data.trust = Some(95);
        data.source = Some("NSRL".to_string());
        data.file_name = Some("notepad.exe".to_string());
        let obs = HashLookup::to_observation(&ioc(), &IndicatorType::Md5, data).unwrap();
        assert_eq!(obs.confidence, 0);
        assert!(obs.tags.contains(&"known-good".to_string()));
        assert_eq!(obs.context.get("trust").map(String::as_str), Some("95"));
        assert_eq!(obs.context.get("source").map(String::as_str), Some("NSRL"));
        assert_eq!(
            obs.context.get("filename").map(String::as_str),
            Some("notepad.exe")
        );
    }

    #[test]
    fn known_malicious_is_a_positive_signal() {
        let mut data = entry();
        data.trust = Some(10);
        data.known_malicious = true;
        data.sources = vec!["SetA".to_string(), "SetB".to_string()];
        let obs = HashLookup::to_observation(&ioc(), &IndicatorType::Sha256, data).unwrap();
        assert_eq!(obs.confidence, MALICIOUS_CONFIDENCE);
        assert!(obs.tags.contains(&"known-malicious".to_string()));
        assert_eq!(
            obs.context.get("source").map(String::as_str),
            Some("SetA, SetB")
        );
    }

    #[test]
    fn low_trust_unknown_emits_nothing() {
        let mut data = entry();
        data.trust = Some(10);
        assert!(HashLookup::to_observation(&ioc(), &IndicatorType::Md5, data).is_none());
        // No trust at all, no malicious flag → nothing.
        assert!(HashLookup::to_observation(&ioc(), &IndicatorType::Md5, entry()).is_none());
    }
}
