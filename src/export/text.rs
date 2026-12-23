//! Plain-text export — one indicator value per line, nothing else.
//!
//! The rawest possible output: just the IOC values, newline-separated, ready to
//! drop into a blocklist, a firewall import, a SIEM watchlist, or `grep -f`.
//! Order is preserved, so a recency-sorted result exports newest-first.

use crate::model::indicator::Indicator;

pub fn render(indicators: &[Indicator]) -> String {
    let mut out = String::with_capacity(indicators.len() * 16);
    for ind in indicators {
        out.push_str(&ind.value);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::indicator::IndicatorType;

    fn ind(value: &str) -> Indicator {
        Indicator {
            value: value.to_string(),
            indicator_type: IndicatorType::Domain,
            confidence: 80,
            tags: Vec::new(),
            attack_patterns: Vec::new(),
            relationships: Vec::new(),
            observations: Vec::new(),
        }
    }

    #[test]
    fn one_value_per_line_in_order() {
        let out = render(&[ind("evil.example"), ind("1.2.3.4")]);
        assert_eq!(out, "evil.example\n1.2.3.4\n");
    }

    #[test]
    fn empty_input_is_empty_output() {
        assert_eq!(render(&[]), "");
    }
}
