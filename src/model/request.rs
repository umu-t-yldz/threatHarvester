//! The unified request type. One engine serves both verbs.

use super::entity::ThreatEntity;

/// A single unit of work for the engine.
#[derive(Debug, Clone)]
pub enum Request {
    /// Enrich a single IOC value — its type is auto-detected by the IOC-type
    /// modules, then every capable source is queried for reputation/context.
    Enrich(RawIoc),

    /// Collect IOCs related to a threat entity (actor / malware family / campaign).
    Collect {
        entity: ThreatEntity,
        filters: Filters,
    },
}

/// A raw, not-yet-typed IOC value supplied by the user (may be defanged).
#[derive(Debug, Clone)]
pub struct RawIoc {
    pub value: String,
}

impl RawIoc {
    pub fn new(value: impl Into<String>) -> Self {
        Self {
            value: value.into(),
        }
    }
}

/// How the final, aggregated result list is ordered before the `head` cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    /// Newest sighting first (each indicator's most-recent first/last-seen).
    Recent,
    /// Highest consensus confidence first.
    Confidence,
}

/// Optional constraints applied to a `Collect` request.
///
/// `max_results` / `lookback_days` bound the *source queries*; `tag`,
/// `ioc_type`, and `min_confidence` filter the *aggregated indicators* after
/// consensus scoring; `sort` / `head` order and cap that final list;
/// `dedupe_url_hosts` collapses many endpoints on one host to a single URL.
#[derive(Debug, Clone)]
pub struct Filters {
    /// Look back this many days (`None` = use each source's default).
    pub lookback_days: Option<u32>,
    /// Cap results per source (`None` = each source's API maximum). Sources
    /// log a warning when a response hits the cap, so truncation is never silent.
    pub max_results: Option<usize>,
    /// Keep only indicators with a tag containing this substring (case-insensitive).
    pub tag: Option<String>,
    /// Drop indicators with a tag containing this substring (case-insensitive) —
    /// the inverse of `tag`, for stripping false-positive families (e.g. the
    /// unrelated `keylogger` samples an aggressive actor alias pulls in).
    pub exclude_tag: Option<String>,
    /// Keep only indicators of this type tag (e.g. `sha256`, `ipv4`, `url`).
    /// A comma-separated list keeps any of them — e.g. `ipv4,ipv6,domain,url`
    /// for all network IOCs in one pass.
    pub ioc_type: Option<String>,
    /// Keep only indicators whose consensus confidence is at least this.
    pub min_confidence: Option<u8>,
    /// Keep only indicators most recently seen on/after this date. A partial
    /// `YYYY-MM-DD` compares lexically against the stored `YYYY-MM-DD HH:MM:SS`
    /// timestamps, so the whole day is included. Undated indicators are dropped
    /// when this is set — recency can't be confirmed for them. See
    /// [`since_days_ago`] for the "last N days" relative form.
    pub since: Option<String>,
    /// Order the final, aggregated result list (`None` = leave in aggregation
    /// order). Applied after all `keeps` filtering, before `head`.
    pub sort: Option<Sort>,
    /// Keep only the first N entries of the final list (after `sort`). This caps
    /// the *entries returned*, unlike `max_results` which caps each source query.
    pub head: Option<usize>,
    /// Collapse URL indicators to one per host: many sources report several
    /// endpoints (paths) on the same host, but for a blocklist a single URL per
    /// `scheme://host[:port]` is enough. Applied after `sort` (so the kept
    /// endpoint is the top-ranked one — e.g. the most recent) and before `head`.
    /// Only affects `url`-type indicators; everything else passes through. On by
    /// default; set false to keep every distinct endpoint.
    pub dedupe_url_hosts: bool,
}

impl Default for Filters {
    fn default() -> Self {
        Self {
            lookback_days: None,
            max_results: None,
            tag: None,
            exclude_tag: None,
            ioc_type: None,
            min_confidence: None,
            since: None,
            sort: None,
            head: None,
            dedupe_url_hosts: true,
        }
    }
}

/// The `scheme://host[:port]` root of a URL value — lowercased, with any path,
/// query, fragment, and userinfo stripped. This is the dedup key for "one
/// endpoint per host". Returns `None` when `value` has no `://`, so values that
/// aren't URLs are never collapsed together.
fn url_authority(value: &str) -> Option<String> {
    let (scheme, rest) = value.split_once("://")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    // Strip any `user:pass@` userinfo, keeping just the host[:port].
    let host = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    Some(format!("{}://{}", scheme.to_lowercase(), host.to_lowercase()))
}

/// The cutoff date (`YYYY-MM-DD`, UTC) `days` days before today — the relative
/// ("last N days") form of the [`Filters::since`] filter. Compared lexically
/// against stored timestamps, so callers pass the result straight into `since`.
pub fn since_days_ago(days: u32) -> String {
    (chrono::Utc::now() - chrono::Duration::days(days as i64))
        .format("%Y-%m-%d")
        .to_string()
}

impl Filters {
    /// Does this indicator pass the result filters (tag / type / confidence)?
    pub fn keeps(&self, ind: &crate::model::indicator::Indicator) -> bool {
        if let Some(min) = self.min_confidence {
            if ind.confidence < min {
                return false;
            }
        }
        if let Some(ty) = &self.ioc_type {
            // A comma-separated list keeps any of the listed types, so a single
            // `--type ipv4,ipv6,domain,url` pulls all network IOCs at once. A
            // bare single type still works (no comma → a one-element set).
            let tag = ind.indicator_type.as_tag();
            if !ty.split(',').any(|t| t.trim().eq_ignore_ascii_case(tag)) {
                return false;
            }
        }
        if let Some(tag) = &self.tag {
            let needle = tag.to_lowercase();
            if !ind.tags.iter().any(|t| t.to_lowercase().contains(&needle)) {
                return false;
            }
        }
        if let Some(ex) = &self.exclude_tag {
            let needle = ex.to_lowercase();
            if ind.tags.iter().any(|t| t.to_lowercase().contains(&needle)) {
                return false;
            }
        }
        if let Some(since) = &self.since {
            // Undated indicators can't be confirmed recent, so they're dropped.
            match ind.last_seen() {
                Some(seen) if seen.as_str() >= since.as_str() => {}
                _ => return false,
            }
        }
        true
    }

    /// Order the aggregated, already-`keeps`-filtered list per `sort`, collapse
    /// URL endpoints to one per host (`dedupe_url_hosts`), then keep only the
    /// first `head` entries. Recency sorts by each indicator's newest sighting
    /// (undated last); the sort is stable, so ties hold aggregation order.
    pub fn finalize(&self, indicators: &mut Vec<crate::model::indicator::Indicator>) {
        use crate::model::indicator::IndicatorType;
        match self.sort {
            // Newest first: compare b-vs-a so larger (later) timestamps lead;
            // `None` (undated) is less than any `Some`, so it falls to the end.
            Some(Sort::Recent) => {
                indicators.sort_by(|a, b| b.last_seen().cmp(&a.last_seen()));
            }
            Some(Sort::Confidence) => {
                indicators.sort_by(|a, b| b.confidence.cmp(&a.confidence));
            }
            None => {}
        }
        // One URL per host: keep the first (now top-ranked) endpoint per
        // `scheme://host`, drop the rest. Runs after sort so the survivor is the
        // best-ranked endpoint, and before `head` so the cap counts hosts.
        if self.dedupe_url_hosts {
            let mut seen = std::collections::HashSet::new();
            indicators.retain(|ind| {
                if ind.indicator_type != IndicatorType::Url {
                    return true;
                }
                match url_authority(&ind.value) {
                    Some(auth) => seen.insert(auth),
                    None => true, // not parseable as a URL → leave it alone
                }
            });
        }
        if let Some(n) = self.head {
            indicators.truncate(n);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::indicator::{Indicator, IndicatorType};

    fn ind(ty: IndicatorType, conf: u8, tags: &[&str]) -> Indicator {
        Indicator {
            value: "v".into(),
            indicator_type: ty,
            confidence: conf,
            tags: tags.iter().map(|s| s.to_string()).collect(),
            attack_patterns: Vec::new(),
            relationships: Vec::new(),
            observations: Vec::new(),
        }
    }

    #[test]
    fn empty_filters_keep_everything() {
        let f = Filters::default();
        assert!(f.keeps(&ind(IndicatorType::Url, 10, &[])));
    }

    #[test]
    fn type_and_confidence_and_tag_all_apply() {
        let f = Filters {
            ioc_type: Some("sha256".into()),
            min_confidence: Some(80),
            tag: Some("ransomware".into()),
            ..Default::default()
        };
        assert!(f.keeps(&ind(IndicatorType::Sha256, 90, &["LockBit ransomware"])));
        assert!(!f.keeps(&ind(IndicatorType::Sha256, 90, &["trojan"]))); // wrong tag
        assert!(!f.keeps(&ind(IndicatorType::Sha256, 70, &["ransomware"]))); // too low
        assert!(!f.keeps(&ind(IndicatorType::Url, 90, &["ransomware"]))); // wrong type
    }

    #[test]
    fn comma_separated_type_keeps_any_listed_network_type() {
        // One filter for all network IOCs; file hashes are dropped.
        let f = Filters {
            ioc_type: Some("ipv4,ipv6,domain,url".into()),
            ..Default::default()
        };
        assert!(f.keeps(&ind(IndicatorType::IPv4, 50, &[])));
        assert!(f.keeps(&ind(IndicatorType::IPv6, 50, &[])));
        assert!(f.keeps(&ind(IndicatorType::Domain, 50, &[])));
        assert!(f.keeps(&ind(IndicatorType::Url, 50, &[])));
        assert!(!f.keeps(&ind(IndicatorType::Sha256, 50, &[])));
        // Whitespace around entries is tolerated, and a bare single type still works.
        let spaced = Filters {
            ioc_type: Some("domain, ipv4".into()),
            ..Default::default()
        };
        assert!(spaced.keeps(&ind(IndicatorType::Domain, 50, &[])));
        assert!(!spaced.keeps(&ind(IndicatorType::Url, 50, &[])));
        let single = Filters {
            ioc_type: Some("ipv4".into()),
            ..Default::default()
        };
        assert!(single.keeps(&ind(IndicatorType::IPv4, 50, &[])));
        assert!(!single.keeps(&ind(IndicatorType::Domain, 50, &[])));
    }

    #[test]
    fn exclude_tag_drops_matching_and_keeps_the_rest() {
        let f = Filters {
            exclude_tag: Some("keylogger".into()),
            ..Default::default()
        };
        // Turla's Snake rootkit stays; the unrelated Snake Keylogger is dropped.
        assert!(f.keeps(&ind(IndicatorType::Sha256, 90, &["Snake", "rootkit"])));
        assert!(!f.keeps(&ind(
            IndicatorType::Sha256,
            90,
            &["SnakeKeylogger", "keylogger"]
        )));
    }

    fn dated(first: Option<&str>, last: Option<&str>) -> Indicator {
        let mut o = crate::model::indicator::Observation::new("v", IndicatorType::Sha256, "S", 90);
        o.first_seen = first.map(str::to_string);
        o.last_seen = last.map(str::to_string);
        Indicator {
            value: "v".into(),
            indicator_type: IndicatorType::Sha256,
            confidence: 90,
            tags: Vec::new(),
            attack_patterns: Vec::new(),
            relationships: Vec::new(),
            observations: vec![o],
        }
    }

    #[test]
    fn since_keeps_recent_and_drops_old_and_undated() {
        let f = Filters {
            since: Some("2026-06-01".into()),
            ..Default::default()
        };
        // On/after the cutoff (whole day included via lexical compare).
        assert!(f.keeps(&dated(Some("2026-07-15 09:00:00"), None)));
        assert!(f.keeps(&dated(Some("2026-06-01 00:00:00"), None)));
        // Before the cutoff.
        assert!(!f.keeps(&dated(Some("2026-05-31 23:59:59"), None)));
        // Recency uses the newest of first/last-seen: old first, recent last.
        assert!(f.keeps(&dated(Some("2024-01-01 00:00:00"), Some("2026-07-01 00:00:00"))));
        // Undated is dropped when a date filter is active.
        assert!(!f.keeps(&dated(None, None)));
    }

    #[test]
    fn finalize_sorts_by_recency_then_caps_to_head() {
        // Three dated indicators, out of recency order.
        let mk = |v: &str, last: &str| {
            let mut o = crate::model::indicator::Observation::new(v, IndicatorType::IPv4, "S", 50);
            o.last_seen = Some(last.to_string());
            Indicator {
                value: v.into(),
                indicator_type: IndicatorType::IPv4,
                confidence: 50,
                tags: Vec::new(),
                attack_patterns: Vec::new(),
                relationships: Vec::new(),
                observations: vec![o],
            }
        };
        let f = Filters {
            sort: Some(Sort::Recent),
            head: Some(2),
            ..Default::default()
        };
        let mut items = vec![
            mk("old", "2026-01-01 00:00:00"),
            mk("newest", "2026-07-20 00:00:00"),
            mk("middle", "2026-05-01 00:00:00"),
        ];
        f.finalize(&mut items);
        // Newest first, capped at 2 → the oldest is dropped.
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].value, "newest");
        assert_eq!(items[1].value, "middle");
    }

    #[test]
    fn finalize_leaves_non_url_values_untouched() {
        // Default dedupe is on, but these aren't URLs (no `://`), so nothing is
        // collapsed and, with no sort/head, order is preserved.
        let f = Filters::default();
        let mut items = vec![ind(IndicatorType::Url, 10, &[]), ind(IndicatorType::IPv4, 20, &[])];
        f.finalize(&mut items);
        assert_eq!(items.len(), 2);
    }

    fn url(value: &str, last: &str) -> Indicator {
        let mut o = crate::model::indicator::Observation::new(value, IndicatorType::Url, "S", 50);
        o.last_seen = Some(last.to_string());
        Indicator {
            value: value.into(),
            indicator_type: IndicatorType::Url,
            confidence: 50,
            tags: Vec::new(),
            attack_patterns: Vec::new(),
            relationships: Vec::new(),
            observations: vec![o],
        }
    }

    #[test]
    fn finalize_collapses_urls_to_one_endpoint_per_host() {
        let f = Filters::default(); // dedupe_url_hosts on by default
        let mut items = vec![
            url("http://1.2.3.4/a.php", "2026-07-01 00:00:00"),
            url("http://1.2.3.4/b.php", "2026-07-02 00:00:00"),
            url("http://1.2.3.4/login", "2026-07-03 00:00:00"),
            url("http://evil.example/x", "2026-07-01 00:00:00"),
            // Same host, different scheme/port → a distinct endpoint, kept.
            url("https://1.2.3.4/a.php", "2026-07-01 00:00:00"),
            url("http://1.2.3.4:8080/a", "2026-07-01 00:00:00"),
        ];
        f.finalize(&mut items);
        let values: Vec<&str> = items.iter().map(|i| i.value.as_str()).collect();
        // First endpoint per scheme://host[:port] survives; extra 1.2.3.4 paths drop.
        assert_eq!(
            values,
            vec![
                "http://1.2.3.4/a.php",
                "http://evil.example/x",
                "https://1.2.3.4/a.php",
                "http://1.2.3.4:8080/a",
            ]
        );
    }

    #[test]
    fn dedupe_keeps_the_most_recent_endpoint_when_sorted() {
        // With a recency sort, the survivor per host is the newest endpoint.
        let f = Filters {
            sort: Some(Sort::Recent),
            ..Default::default()
        };
        let mut items = vec![
            url("http://1.2.3.4/old", "2026-01-01 00:00:00"),
            url("http://1.2.3.4/new", "2026-07-20 00:00:00"),
            url("http://1.2.3.4/mid", "2026-05-01 00:00:00"),
        ];
        f.finalize(&mut items);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].value, "http://1.2.3.4/new");
    }

    #[test]
    fn opting_out_keeps_every_url_endpoint() {
        let f = Filters {
            dedupe_url_hosts: false,
            ..Default::default()
        };
        let mut items = vec![
            url("http://1.2.3.4/a", "2026-07-01 00:00:00"),
            url("http://1.2.3.4/b", "2026-07-01 00:00:00"),
        ];
        f.finalize(&mut items);
        assert_eq!(items.len(), 2);
    }

    #[test]
    fn dedupe_runs_before_head_so_the_cap_counts_hosts() {
        let f = Filters {
            head: Some(2),
            ..Default::default()
        };
        let mut items = vec![
            url("http://a.example/1", "2026-07-01 00:00:00"),
            url("http://a.example/2", "2026-07-01 00:00:00"),
            url("http://b.example/1", "2026-07-01 00:00:00"),
            url("http://c.example/1", "2026-07-01 00:00:00"),
        ];
        f.finalize(&mut items);
        // Three distinct hosts collapse first; head 2 then keeps a.example + b.example.
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].value, "http://a.example/1");
        assert_eq!(items[1].value, "http://b.example/1");
    }

    #[test]
    fn since_days_ago_is_a_yyyy_mm_dd_date() {
        let d = since_days_ago(30);
        assert_eq!(d.len(), 10);
        assert_eq!(d.matches('-').count(), 2);
        // Today is never before "30 days ago".
        assert!(since_days_ago(0) >= d);
    }

    #[test]
    fn exclude_tag_composes_with_include_tag() {
        // Keep ComRAT-tagged samples but drop any also tagged as a keylogger.
        let f = Filters {
            tag: Some("comrat".into()),
            exclude_tag: Some("keylogger".into()),
            ..Default::default()
        };
        assert!(f.keeps(&ind(IndicatorType::Sha256, 90, &["ComRAT"])));
        assert!(!f.keeps(&ind(IndicatorType::Sha256, 90, &["ComRAT", "keylogger"])));
        assert!(!f.keeps(&ind(IndicatorType::Sha256, 90, &["Kazuar"]))); // lacks include tag
    }
}
