//! Consensus confidence scoring.

use crate::model::indicator::Observation;
use std::collections::HashMap;

/// Tag an allowlist source attaches to a value it vouches for as *known-good*
/// (e.g. CIRCL hashlookup). Such observations never assert a threat; instead
/// they actively *dampen* the consensus score. See [`consensus`].
pub const TAG_KNOWN_GOOD: &str = "known-good";

/// Context key (on a [`TAG_KNOWN_GOOD`] observation) carrying the allowlist's
/// trust in the entry, as a `0..=100` string. A very high trust triggers a
/// hard cap on the final score. See [`consensus`].
pub const CTX_TRUST: &str = "trust";

/// Trust at or above this value triggers the high-trust cap.
const HIGH_TRUST_THRESHOLD: f64 = 90.0;

/// The ceiling imposed on the final score when a high-trust allowlist entry is
/// present. Deliberately non-zero: see [`consensus`].
const HIGH_TRUST_CAP: u8 = 20;

/// Combine per-source confidences into a single consensus score in `0..=100`.
///
/// # Agreement among threat signals
///
/// The score starts from the highest single-source claim, then each
/// *additional* agreeing source closes half of the remaining gap to 100. So
/// agreement raises confidence with diminishing returns, and a lone
/// low-confidence claim stays low:
///
/// | sources | result (max = 60) |
/// |---------|-------------------|
/// | 1       | 60                |
/// | 2       | 80                |
/// | 3       | 90                |
/// | 4       | 95                |
///
/// Per-source *reliability weights* (lowercase source name → `0.0..=1.0`,
/// unlisted = 1.0) scale both effects: a source's own claim counts as
/// `confidence × weight`, and its agreement closes `weight × half` of the
/// remaining gap. Gap-closing is multiplicative, so the result does not depend
/// on observation order.
///
/// # Neutrality of zero-confidence observations
///
/// An observation whose *effective* confidence (`confidence × weight`) is `0`
/// is a non-assertion — it reports presence without claiming any threat. Such
/// an observation must **not** close any gap: counting it as an agreeing source
/// would raise the score off nothing. This also makes a zero-weighted source
/// truly mute (consistent with reliability weight `0.0`).
///
/// # Known-good (allowlist) suppression
///
/// Observations tagged [`TAG_KNOWN_GOOD`] carry an allowlist signal and are
/// handled separately from threat signals:
///
/// * They are **excluded** from the normal consensus (they are neither the
///   anchor nor a gap-closing agreement). They remain in the indicator's
///   observation list for provenance, and their tag stays visible.
/// * They **actively dampen** the result. After computing the normal consensus
///   over the non-known-good observations, the result is multiplied by
///   `1 - 0.5 * weight(kg)` for every known-good observation. One full-weight
///   known-good halves the score; two quarter it; source weights scale the
///   effect; the product is order-independent. A lone known-good observation
///   therefore yields `0` (empty threat consensus × anything = 0).
/// * **High-trust cap.** If any known-good observation carries
///   `context["trust"] >= 90`, the final score is capped at `20`. It is
///   deliberately *not* capped at `0`: an allowlist entry can be wrong — a hash
///   collision or a poisoned/compromised allowlist could mask a genuine threat
///   — so a strong independent threat signal must still leave a residual,
///   non-zero score to flag for review. The `known-good` tag stays visible on
///   the indicator either way, so an analyst always sees the allowlist claim.
///
/// `known-malicious` and every other tag are ordinary threat signals and are
/// unaffected by any of the above.
pub fn consensus(observations: &[Observation], weights: &HashMap<String, f64>) -> u8 {
    if observations.is_empty() {
        return 0;
    }
    let weight_of = |o: &Observation| -> f64 {
        weights
            .get(&o.source.to_lowercase())
            .copied()
            .unwrap_or(1.0)
            .clamp(0.0, 1.0)
    };
    let is_known_good = |o: &Observation| o.tags.iter().any(|t| t == TAG_KNOWN_GOOD);

    // Split allowlist observations out of the threat consensus entirely.
    let (known_good, threat): (Vec<&Observation>, Vec<&Observation>) =
        observations.iter().partition(|o| is_known_good(o));

    // Normal consensus over the threat observations only.
    let base = threat_consensus(&threat, &weight_of);

    // Each known-good observation multiplicatively dampens the result.
    let dampened: f64 = known_good
        .iter()
        .fold(base, |acc, o| acc * (1.0 - 0.5 * weight_of(o)));

    // High-trust allowlist entries additionally cap the score.
    let capped = if known_good.iter().any(|o| {
        o.context
            .get(CTX_TRUST)
            .and_then(|t| t.trim().parse::<f64>().ok())
            .is_some_and(|t| t >= HIGH_TRUST_THRESHOLD)
    }) {
        dampened.min(HIGH_TRUST_CAP as f64)
    } else {
        dampened
    };

    capped.round().clamp(0.0, 100.0) as u8
}

/// Normal consensus over threat-signal observations only (no known-good).
///
/// Returns a float in `0.0..=100.0` so the caller can apply dampening before
/// rounding. An observation with zero effective confidence does not close any
/// gap (see the neutrality rule in [`consensus`]).
fn threat_consensus(observations: &[&Observation], weight_of: &impl Fn(&Observation) -> f64) -> f64 {
    if observations.is_empty() {
        return 0.0;
    }

    let effective: Vec<f64> = observations
        .iter()
        .map(|o| o.confidence as f64 * weight_of(o))
        .collect();
    let (anchor_idx, anchor) = effective
        .iter()
        .copied()
        .enumerate()
        .max_by(|a, b| a.1.total_cmp(&b.1))
        .expect("non-empty checked above");

    let remaining_gap: f64 = observations
        .iter()
        .enumerate()
        // Skip the anchor, and skip non-assertions (zero effective confidence):
        // a source that claims nothing cannot count as agreement.
        .filter(|(i, _)| *i != anchor_idx && effective[*i] > 0.0)
        .map(|(_, o)| 1.0 - 0.5 * weight_of(o))
        .product();
    100.0 - (100.0 - anchor) * remaining_gap
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::indicator::IndicatorType;

    fn obs(source: &str, conf: u8) -> Observation {
        Observation::new("v", IndicatorType::IPv4, source, conf)
    }

    fn tagged(source: &str, conf: u8, tags: &[&str]) -> Observation {
        let mut o = obs(source, conf);
        o.tags = tags.iter().map(|s| s.to_string()).collect();
        o
    }

    fn known_good(source: &str, trust: Option<&str>) -> Observation {
        let mut o = tagged(source, 0, &[TAG_KNOWN_GOOD]);
        if let Some(t) = trust {
            o.context.insert(CTX_TRUST.to_string(), t.to_string());
        }
        o
    }

    fn no_weights() -> HashMap<String, f64> {
        HashMap::new()
    }

    #[test]
    fn empty_is_zero() {
        assert_eq!(consensus(&[], &no_weights()), 0);
    }

    #[test]
    fn single_source_is_its_own_confidence() {
        assert_eq!(consensus(&[obs("s", 60)], &no_weights()), 60);
    }

    #[test]
    fn agreement_closes_half_the_gap_each_time() {
        assert_eq!(consensus(&[obs("a", 60), obs("b", 60)], &no_weights()), 80);
        assert_eq!(
            consensus(&[obs("a", 60), obs("b", 40), obs("c", 50)], &no_weights()),
            90
        );
    }

    #[test]
    fn weight_scales_a_sources_own_claim() {
        let w = HashMap::from([("shodan".to_string(), 0.5)]);
        // 80 × 0.5 = 40 effective, alone.
        assert_eq!(consensus(&[obs("Shodan", 80)], &w), 40);
    }

    #[test]
    fn weight_scales_agreement_boost() {
        let w = HashMap::from([("b".to_string(), 0.5)]);
        // Anchor 60; b closes 0.5×0.5 = a quarter of the gap: 60 + 40×0.25 = 70.
        assert_eq!(consensus(&[obs("a", 60), obs("b", 60)], &w), 70);
    }

    #[test]
    fn zero_weight_mutes_a_source_entirely() {
        let w = HashMap::from([("junk".to_string(), 0.0)]);
        assert_eq!(consensus(&[obs("a", 60), obs("Junk", 100)], &w), 60);
    }

    #[test]
    fn result_is_order_independent() {
        let w = HashMap::from([("b".to_string(), 0.3)]);
        let forward = consensus(&[obs("a", 70), obs("b", 50), obs("c", 20)], &w);
        let reversed = consensus(&[obs("c", 20), obs("b", 50), obs("a", 70)], &w);
        assert_eq!(forward, reversed);
    }

    // --- neutrality of zero-confidence observations -------------------------

    #[test]
    fn zero_confidence_observation_does_not_raise_the_score() {
        // Regression for the known-good bug: a confidence-0 observation used to
        // count as an agreeing source (70 → 85). It must now be a non-assertion.
        assert_eq!(consensus(&[obs("a", 70), obs("b", 0)], &no_weights()), 70);
    }

    // --- known-good dampening ----------------------------------------------

    #[test]
    fn one_full_weight_known_good_halves_the_score() {
        // Threat consensus 70, one full-weight known-good → 70 × (1 - 0.5) = 35.
        let input = [obs("vt", 70), known_good("hashlookup", None)];
        assert_eq!(consensus(&input, &no_weights()), 35);
    }

    #[test]
    fn two_known_good_quarter_the_score() {
        // 80 × 0.5 × 0.5 = 20.
        let input = [
            obs("a", 60),
            obs("b", 60), // threat consensus 80
            known_good("kg1", None),
            known_good("kg2", None),
        ];
        assert_eq!(consensus(&input, &no_weights()), 20);
    }

    #[test]
    fn source_weight_scales_the_dampening() {
        // Half-weight known-good closes only a quarter: 80 × (1 - 0.5×0.5) = 60.
        let w = HashMap::from([("kg".to_string(), 0.5)]);
        let input = [obs("a", 80), known_good("kg", None)];
        assert_eq!(consensus(&input, &w), 60);
    }

    #[test]
    fn lone_known_good_is_zero() {
        // No threat signal at all → empty consensus (0), dampened → 0.
        assert_eq!(consensus(&[known_good("hashlookup", None)], &no_weights()), 0);
    }

    #[test]
    fn known_good_stays_mute_without_trust_cap() {
        // Without a high trust, only dampening applies (no cap at 20).
        // 90 threat consensus × 0.5 = 45, which exceeds the cap but is not capped.
        let input = [obs("a", 60), obs("b", 60), obs("c", 90), known_good("kg", None)];
        // threat: anchor 90, then 60 and 60 each close half: 90, +5, +2.5 → 97.5
        // 97.5 × 0.5 = 48.75 → 49.
        assert_eq!(consensus(&input, &no_weights()), 49);
    }

    // --- high-trust cap -----------------------------------------------------

    #[test]
    fn high_trust_caps_at_twenty_despite_strong_signals() {
        // Multiple strong bad signals would score ~95+, but a trust-95
        // allowlist entry caps the result at 20.
        let input = [
            obs("a", 90),
            obs("b", 90),
            obs("c", 90),
            known_good("hashlookup", Some("95")),
        ];
        assert_eq!(consensus(&input, &no_weights()), HIGH_TRUST_CAP);
    }

    #[test]
    fn trust_exactly_ninety_caps() {
        let input = [obs("a", 95), obs("b", 95), known_good("kg", Some("90"))];
        assert_eq!(consensus(&input, &no_weights()), HIGH_TRUST_CAP);
    }

    #[test]
    fn trust_below_ninety_does_not_cap() {
        // trust 89: dampening only. 80 × 0.5 = 40, not capped to 20.
        let input = [obs("a", 60), obs("b", 60), known_good("kg", Some("89"))];
        assert_eq!(consensus(&input, &no_weights()), 40);
    }

    #[test]
    fn high_trust_cap_only_lowers_never_raises() {
        // A weak signal already below the cap is not lifted up to 20.
        let input = [obs("a", 10), known_good("kg", Some("99"))];
        // 10 × 0.5 = 5, min(5, 20) = 5.
        assert_eq!(consensus(&input, &no_weights()), 5);
    }

    // --- known-malicious is a normal signal ---------------------------------

    #[test]
    fn known_malicious_scores_normally() {
        // The `known-malicious` tag is just an ordinary threat signal.
        let input = [
            tagged("hashlookup", 50, &["known-malicious"]),
            obs("vt", 70),
        ];
        // anchor 70, 50 closes half: 70 + 15 = 85.
        assert_eq!(consensus(&input, &no_weights()), 85);
    }
}
