//! Hybrid Analysis (CrowdStrike Falcon Sandbox, `hybrid-analysis.com`) —
//! sandbox verdicts for file hashes plus raw sample download.
//!
//! `lookup` reads a hash's aggregated report (`GET overview/{sha256}`); `search`
//! finds a family/campaign's samples by AV family, falling back to tag (the tag
//! index is fuzzy and case-insensitive, so a bare group name like `LockBit`
//! matches). `fetch_sample` pulls the raw binary as a **gzip** stream — a
//! different container from abuse.ch's password ZIP, handled by the download
//! layer via [`SampleFormat::Gzip`].
//!
//! Following the clean-verdict convention, only `malicious`/`suspicious`
//! verdicts emit an observation — a "no specific threat" / "whitelisted" report
//! is silence, not a negative claim.
//!
//! Every failure path (auth, tier/forbidden, rate limit, unexpected status or
//! body) is logged, so a missing sample is never silent.

use super::{Capability, Operation, Sample, SampleFormat, ThreatSource};
use crate::model::entity::ThreatEntity;
use crate::model::indicator::{IndicatorType, Observation};
use crate::model::request::{Filters, RawIoc};
use crate::util::{http_client, send_with_retry};
use anyhow::Result;
use async_trait::async_trait;
use log::{debug, info, warn};
use reqwest::{Client, RequestBuilder, Response, StatusCode};
use serde::Deserialize;
use std::env;

const API: &str = "https://hybrid-analysis.com/api/v2";

/// Hybrid Analysis requires a descriptive User-Agent; requests without one are
/// rejected. Their docs use this literal value.
const USER_AGENT: &str = "Falcon Sandbox";

/// `search/terms` returns a single fixed-size page (observed max 200 rows).
const SEARCH_API_MAX: usize = 200;

/// A `malicious` verdict with no numeric `threat_score` still warrants a strong
/// claim — a sandbox calling a sample malicious is a real signal.
const MALICIOUS_FLOOR: u8 = 90;
/// A `suspicious` verdict maps to a fixed mid confidence when unscored.
const SUSPICIOUS_CONFIDENCE: u8 = 45;

pub struct HybridAnalysis {
    client: Client,
    api_key: String,
}

impl HybridAnalysis {
    /// Build from `HYBRID_ANALYSIS_KEY`; returns `None` if absent/empty.
    pub fn from_env() -> Option<Self> {
        let api_key = env::var("HYBRID_ANALYSIS_KEY")
            .ok()
            .filter(|k| !k.is_empty())?;
        Some(Self {
            client: http_client(),
            api_key,
        })
    }

    /// Attach the auth + accept headers every request needs.
    fn authed(&self, req: RequestBuilder, accept: &str) -> RequestBuilder {
        req.header("api-key", &self.api_key)
            .header("User-Agent", USER_AGENT)
            .header("accept", accept)
    }

    /// Map an HTTP response to `Some(resp)` on success, `None` on a handled
    /// miss/failure — logging every non-success so nothing fails silently.
    /// `ctx` labels the operation in log lines.
    fn classify(resp: Response, ctx: &str) -> Option<Response> {
        match resp.status() {
            s if s.is_success() => Some(resp),
            StatusCode::NOT_FOUND => {
                debug!("HybridAnalysis {ctx}: not found");
                None
            }
            StatusCode::UNAUTHORIZED => {
                warn!("HybridAnalysis unauthorized ({ctx}) — check HYBRID_ANALYSIS_KEY");
                None
            }
            StatusCode::FORBIDDEN => {
                warn!("HybridAnalysis forbidden ({ctx}) — your API tier may not permit this");
                None
            }
            StatusCode::TOO_MANY_REQUESTS => {
                warn!("HybridAnalysis rate limit exceeded ({ctx}); backing off");
                None
            }
            s => {
                warn!("HybridAnalysis HTTP {s} ({ctx})");
                None
            }
        }
    }

    async fn get_json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<Option<T>> {
        let req = self.authed(self.client.get(format!("{API}/{path}")), "application/json");
        let Some(resp) = Self::classify(send_with_retry(req).await?, path) else {
            return Ok(None);
        };
        Ok(Some(resp.json::<T>().await?))
    }

    /// One `search/terms` query on a single field (`vx_family` or `tag`).
    async fn search_terms(&self, field: &'static str, value: &str) -> Result<Vec<Row>> {
        let req = self
            .authed(
                self.client.post(format!("{API}/search/terms")),
                "application/json",
            )
            .form(&[(field, value)]);
        let ctx = "search/terms";
        let Some(resp) = Self::classify(send_with_retry(req).await?, ctx) else {
            return Ok(Vec::new());
        };
        let parsed: SearchResponse = resp.json().await?;
        Ok(parsed.result)
    }

    /// Verdict + optional sandbox score → confidence, or `None` to stay silent.
    fn confidence_for(verdict: &str, threat_score: Option<u8>) -> Option<u8> {
        match verdict {
            "malicious" => Some(
                threat_score
                    .unwrap_or(MALICIOUS_FLOOR)
                    .clamp(MALICIOUS_FLOOR, 100),
            ),
            "suspicious" => Some(
                threat_score
                    .map(|s| s.clamp(25, 60))
                    .unwrap_or(SUSPICIOUS_CONFIDENCE),
            ),
            // "no specific threat" / "whitelisted" / "no verdict" → no claim.
            _ => None,
        }
    }

    /// Shared observation builder for both lookup (overview) and search (row).
    fn build_observation(
        sha256: String,
        verdict: &str,
        threat_score: Option<u8>,
        vx_family: Option<&str>,
        file_type: Option<String>,
        size: Option<u64>,
        av_detect: Option<&str>,
        tags: Vec<String>,
        first_seen: Option<String>,
    ) -> Option<Observation> {
        let confidence = Self::confidence_for(verdict, threat_score)?;
        let mut obs = Observation::new(sha256, IndicatorType::Sha256, "HybridAnalysis", confidence);
        obs.first_seen = first_seen;
        obs.tags = tags;
        obs.context
            .insert("verdict".to_string(), verdict.to_string());
        if let Some(score) = threat_score {
            obs.context
                .insert("threat_score".to_string(), score.to_string());
        }
        if let Some(family) = vx_family.filter(|f| !f.is_empty()) {
            obs.context.insert("family".to_string(), family.to_string());
        }
        if let Some(ft) = file_type.filter(|f| !f.is_empty()) {
            obs.context.insert("file_type".to_string(), ft);
        }
        if let Some(sz) = size {
            obs.context.insert("size".to_string(), sz.to_string());
        }
        if let Some(av) = av_detect.filter(|a| !a.is_empty()) {
            obs.context.insert("av_detect".to_string(), av.to_string());
        }
        Some(obs)
    }
}

#[derive(Deserialize)]
struct Overview {
    sha256: String,
    #[serde(default)]
    verdict: Option<String>,
    #[serde(default)]
    threat_score: Option<u8>,
    #[serde(default)]
    vx_family: Option<String>,
    /// Overview serves this as an array of short type tags.
    #[serde(default)]
    type_short: Vec<String>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    tags: Vec<String>,
    #[serde(default)]
    first_seen: Option<String>,
    #[serde(default)]
    analysis_start_time: Option<String>,
}

#[derive(Deserialize)]
struct SearchResponse {
    #[serde(default)]
    result: Vec<Row>,
}

#[derive(Deserialize)]
struct Row {
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default)]
    verdict: Option<String>,
    #[serde(default)]
    threat_score: Option<u8>,
    #[serde(default)]
    vx_family: Option<String>,
    #[serde(default)]
    av_detect: Option<String>,
    /// Search rows serve this as a single string (unlike overview's array).
    #[serde(default)]
    type_short: Option<String>,
    #[serde(default)]
    size: Option<u64>,
    #[serde(default)]
    analysis_start_time: Option<String>,
}

#[async_trait]
impl ThreatSource for HybridAnalysis {
    fn name(&self) -> &str {
        "HybridAnalysis"
    }

    fn capabilities(&self) -> Capability {
        Capability {
            ioc_types: vec![
                IndicatorType::Md5,
                IndicatorType::Sha1,
                IndicatorType::Sha256,
            ],
            operations: vec![Operation::Lookup, Operation::Search, Operation::Download],
        }
    }

    async fn lookup(&self, ioc: &RawIoc, ty: &IndicatorType) -> Result<Vec<Observation>> {
        if !matches!(
            ty,
            IndicatorType::Md5 | IndicatorType::Sha1 | IndicatorType::Sha256
        ) {
            return Ok(Vec::new());
        }
        debug!("HybridAnalysis overview: {}", ioc.value);
        let Some(ov) = self
            .get_json::<Overview>(&format!("overview/{}", ioc.value))
            .await?
        else {
            return Ok(Vec::new());
        };
        let verdict = ov.verdict.unwrap_or_default();
        let obs = Self::build_observation(
            ov.sha256,
            &verdict,
            ov.threat_score,
            ov.vx_family.as_deref(),
            Some(ov.type_short.join(", ")),
            ov.size,
            None,
            ov.tags,
            ov.first_seen.or(ov.analysis_start_time),
        );
        Ok(obs.into_iter().collect())
    }

    async fn search(&self, entity: &ThreatEntity, filters: &Filters) -> Result<Vec<Observation>> {
        let cap = super::search_cap(filters, SEARCH_API_MAX);
        // Precise AV-family match first; fall back to the fuzzy tag index so a
        // bare group name (e.g. "LockBit") still resolves.
        debug!("HybridAnalysis vx_family search: {}", entity.name);
        let mut rows = self.search_terms("vx_family", &entity.name).await?;
        if rows.is_empty() {
            debug!("HybridAnalysis tag search: {}", entity.name);
            rows = self.search_terms("tag", &entity.name).await?;
        }
        super::warn_if_capped("HybridAnalysis", rows.len(), SEARCH_API_MAX);

        let mut out: Vec<Observation> = Vec::new();
        for row in rows {
            let Some(sha256) = row.sha256 else { continue };
            if out.iter().any(|o| o.value == sha256) {
                continue; // same sample re-analysed in multiple environments
            }
            let verdict = row.verdict.unwrap_or_default();
            if let Some(obs) = Self::build_observation(
                sha256,
                &verdict,
                row.threat_score,
                row.vx_family.as_deref(),
                row.type_short,
                row.size,
                row.av_detect.as_deref(),
                Vec::new(),
                row.analysis_start_time,
            ) {
                out.push(obs);
            }
            if out.len() >= cap {
                break;
            }
        }
        info!(
            "HybridAnalysis: {} malicious/suspicious sample(s) for '{}'",
            out.len(),
            entity.name
        );
        Ok(out)
    }

    async fn fetch_sample(&self, sha256: &str) -> Result<Option<Sample>> {
        debug!("HybridAnalysis sample download: {sha256}");
        let req = self.authed(
            self.client.get(format!("{API}/overview/{sha256}/sample")),
            "application/gzip",
        );
        let Some(resp) = Self::classify(send_with_retry(req).await?, "sample download") else {
            return Ok(None);
        };
        let bytes = resp.bytes().await?;
        // Success serves gzip bytes (magic 1f 8b); a miss serves a JSON error.
        if bytes.starts_with(&[0x1f, 0x8b]) {
            Ok(Some(Sample {
                bytes: bytes.to_vec(),
                format: SampleFormat::Gzip,
                source: "HybridAnalysis",
            }))
        } else if bytes.starts_with(b"{") {
            debug!("HybridAnalysis: sample {sha256} not in corpus");
            Ok(None)
        } else {
            warn!("HybridAnalysis: unexpected non-gzip body for {sha256}");
            Ok(None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdict_bands_follow_ha_semantics() {
        assert_eq!(
            HybridAnalysis::confidence_for("malicious", Some(100)),
            Some(100)
        );
        assert_eq!(HybridAnalysis::confidence_for("malicious", None), Some(90));
        // A low numeric score can't drag a "malicious" verdict below the floor.
        assert_eq!(
            HybridAnalysis::confidence_for("malicious", Some(10)),
            Some(90)
        );
        assert_eq!(HybridAnalysis::confidence_for("suspicious", None), Some(45));
        assert_eq!(
            HybridAnalysis::confidence_for("suspicious", Some(55)),
            Some(55)
        );
        assert_eq!(
            HybridAnalysis::confidence_for("no specific threat", Some(0)),
            None
        );
        assert_eq!(HybridAnalysis::confidence_for("whitelisted", None), None);
    }

    #[test]
    fn clean_verdict_emits_no_observation() {
        assert!(HybridAnalysis::build_observation(
            "a".repeat(64),
            "no specific threat",
            None,
            None,
            Some("peexe".into()),
            Some(1024),
            None,
            Vec::new(),
            None,
        )
        .is_none());
    }

    #[test]
    fn malicious_observation_carries_context() {
        let obs = HybridAnalysis::build_observation(
            "b".repeat(64),
            "malicious",
            Some(100),
            Some("Ransom.LockBit"),
            Some("peexe".into()),
            Some(498128),
            Some("62"),
            vec!["lockbit".into()],
            Some("2026-07-17 14:14:57".into()),
        )
        .unwrap();
        assert_eq!(obs.confidence, 100);
        assert_eq!(obs.source, "HybridAnalysis");
        assert_eq!(obs.indicator_type, IndicatorType::Sha256);
        assert_eq!(
            obs.context.get("verdict").map(String::as_str),
            Some("malicious")
        );
        assert_eq!(
            obs.context.get("family").map(String::as_str),
            Some("Ransom.LockBit")
        );
        assert_eq!(obs.context.get("av_detect").map(String::as_str), Some("62"));
        assert_eq!(obs.tags, vec!["lockbit".to_string()]);
    }

    #[test]
    fn search_response_parses_rows() {
        let r: SearchResponse = serde_json::from_str(
            r#"{"count":1,"result":[{"sha256":"cc","verdict":"malicious","threat_score":100,"vx_family":"Ransom.LockBit","av_detect":"55","type_short":"64-bit exe","size":498128,"analysis_start_time":"2026-07-17 14:14:57"}]}"#,
        )
        .unwrap();
        assert_eq!(r.result.len(), 1);
        assert_eq!(r.result[0].sha256.as_deref(), Some("cc"));
        assert_eq!(r.result[0].verdict.as_deref(), Some("malicious"));
    }

    #[test]
    fn overview_parses_array_type_short() {
        let ov: Overview = serde_json::from_str(
            r#"{"sha256":"dd","verdict":"malicious","threat_score":88,"type_short":["peexe","assembly"],"size":1000,"tags":["emotet"]}"#,
        )
        .unwrap();
        assert_eq!(ov.sha256, "dd");
        assert_eq!(ov.type_short, vec!["peexe", "assembly"]);
    }
}
