//! "What's active right now" — rank the malware families / C2 labels appearing
//! in sources' recent-IOC feeds, so an assessment can start without knowing any
//! group names up front. Each ranked name drops straight into a `collect` call.

use crate::model::indicator::Observation;
use std::collections::{BTreeMap, BTreeSet};

/// Placeholder labels that name no real family — ThreatFox's catch-all buckets.
/// They're dropped from the ranking: they're useless as a `collect` target and
/// would otherwise crowd out actionable families near the top.
const PLACEHOLDER_LABELS: &[&str] = &["unknown malware", "unknown", "unattributed", "n/a"];

/// Is `label` a non-actionable placeholder rather than a real family name?
fn is_placeholder(label: &str) -> bool {
    let l = label.trim().to_lowercase();
    PLACEHOLDER_LABELS.contains(&l.as_str())
}

/// One active label (malware family / C2 name) seen in the recent feed, with how
/// many distinct IOCs carried it and which IOC types those were.
#[derive(Debug, Clone)]
pub struct FamilyTrend {
    /// The family / label name — ready to pass to `collect`.
    pub name: String,
    /// Distinct IOC *values* seen carrying this label in the window (an IOC that
    /// appears twice counts once, so the number reflects breadth of activity).
    pub ioc_count: usize,
    /// The IOC types observed for it (e.g. `ipv4`, `domain`), most-common first.
    pub ioc_types: Vec<String>,
    /// The most recent sighting timestamp across its IOCs, if dated.
    pub last_seen: Option<String>,
}

/// Rank recent-feed observations by activity. A family's name comes from the
/// `malware` context field ThreatFox attaches; observations without one fall
/// back to each of their tags, so tag-only labels still surface. Most active
/// (most distinct IOCs) first; ties break alphabetically for stable output.
pub fn rank(observations: Vec<Observation>) -> Vec<FamilyTrend> {
    struct Acc {
        values: BTreeSet<String>,
        types: BTreeMap<String, usize>,
        last_seen: Option<String>,
    }
    let mut by_name: BTreeMap<String, Acc> = BTreeMap::new();

    for obs in observations {
        // Prefer the explicit family label; fall back to tags so nothing that
        // carries a usable name is dropped.
        let mut labels: Vec<String> = obs
            .context
            .get("malware")
            .filter(|m| !m.trim().is_empty())
            .map(|m| vec![m.clone()])
            .unwrap_or_else(|| obs.tags.clone());
        labels.retain(|l| !l.trim().is_empty() && !is_placeholder(l));
        if labels.is_empty() {
            continue;
        }

        let ty = obs.indicator_type.as_tag().to_string();
        // The newest of first/last-seen is this observation's recency.
        let seen = [obs.first_seen.clone(), obs.last_seen.clone()]
            .into_iter()
            .flatten()
            .filter(|s| !s.trim().is_empty())
            .max();

        for label in labels {
            let acc = by_name.entry(label).or_insert_with(|| Acc {
                values: BTreeSet::new(),
                types: BTreeMap::new(),
                last_seen: None,
            });
            acc.values.insert(obs.value.clone());
            *acc.types.entry(ty.clone()).or_insert(0) += 1;
            if seen > acc.last_seen {
                acc.last_seen = seen.clone();
            }
        }
    }

    let mut trends: Vec<FamilyTrend> = by_name
        .into_iter()
        .map(|(name, acc)| {
            // Order the types by how often they appeared, common first.
            let mut types: Vec<(String, usize)> = acc.types.into_iter().collect();
            types.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            FamilyTrend {
                name,
                ioc_count: acc.values.len(),
                ioc_types: types.into_iter().map(|(t, _)| t).collect(),
                last_seen: acc.last_seen,
            }
        })
        .collect();

    trends.sort_by(|a, b| b.ioc_count.cmp(&a.ioc_count).then_with(|| a.name.cmp(&b.name)));
    trends
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::indicator::IndicatorType;

    fn obs(value: &str, ty: IndicatorType, malware: Option<&str>, tags: &[&str], seen: &str) -> Observation {
        let mut o = Observation::new(value, ty, "ThreatFox", 75);
        o.last_seen = Some(seen.to_string());
        o.tags = tags.iter().map(|s| s.to_string()).collect();
        if let Some(m) = malware {
            o.context.insert("malware".to_string(), m.to_string());
        }
        o
    }

    #[test]
    fn ranks_by_distinct_ioc_count_then_name() {
        let obs = vec![
            obs("1.1.1.1", IndicatorType::IPv4, Some("CobaltStrike"), &[], "2026-07-01"),
            obs("2.2.2.2", IndicatorType::IPv4, Some("CobaltStrike"), &[], "2026-07-02"),
            // Same value twice for CobaltStrike must not inflate the count.
            obs("2.2.2.2", IndicatorType::Domain, Some("CobaltStrike"), &[], "2026-07-03"),
            obs("evil.com", IndicatorType::Domain, Some("AsyncRAT"), &[], "2026-07-01"),
        ];
        let ranked = rank(obs);
        assert_eq!(ranked[0].name, "CobaltStrike");
        assert_eq!(ranked[0].ioc_count, 2); // 1.1.1.1 and 2.2.2.2, not 3
        assert_eq!(ranked[0].last_seen.as_deref(), Some("2026-07-03"));
        assert!(ranked[0].ioc_types.contains(&"ipv4".to_string()));
        assert_eq!(ranked[1].name, "AsyncRAT");
    }

    #[test]
    fn drops_placeholder_family_labels() {
        let ranked = rank(vec![
            obs("1.1.1.1", IndicatorType::IPv4, Some("Unknown malware"), &[], "2026-07-01"),
            obs("2.2.2.2", IndicatorType::IPv4, Some("AsyncRAT"), &[], "2026-07-01"),
        ]);
        // The placeholder is filtered; only the real family survives.
        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].name, "AsyncRAT");
    }

    #[test]
    fn falls_back_to_tags_when_no_malware_label() {
        let ranked = rank(vec![obs(
            "3.3.3.3",
            IndicatorType::IPv4,
            None,
            &["QakBot", "botnet_cc"],
            "2026-07-01",
        )]);
        // Both tags become candidate labels.
        let names: Vec<&str> = ranked.iter().map(|t| t.name.as_str()).collect();
        assert!(names.contains(&"QakBot"));
        assert!(names.contains(&"botnet_cc"));
    }
}
