//! Configuration: an optional TOML file layered over sensible defaults.
//!
//! Everything here is data, not code: source enable/disable toggles, the alias
//! map (restored from v1), rate limits, and cache settings. If no file is found,
//! the defaults below are used, so the tool works with zero configuration.

use serde::Deserialize;
use std::collections::HashMap;
use std::path::Path;

/// Top-level configuration.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct Config {
    pub sources: SourceToggles,
    pub cache: CacheConfig,
    pub ratelimit: RateLimitConfig,
    pub attack: AttackConfig,
    /// Per-source reliability weights in `0.0..=1.0` (lowercase source name →
    /// weight). A source's weight scales both its own confidence claim and how
    /// much its agreement boosts consensus. Unlisted sources weigh 1.0.
    #[serde(default)]
    pub weights: HashMap<String, f64>,
    /// Entity name → search terms (aliases). The name itself is always included.
    #[serde(default = "default_aliases")]
    pub aliases: HashMap<String, Vec<String>>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            sources: SourceToggles::default(),
            cache: CacheConfig::default(),
            ratelimit: RateLimitConfig::default(),
            attack: AttackConfig::default(),
            weights: HashMap::new(),
            aliases: default_aliases(),
        }
    }
}

/// Which sources are enabled (key-gated ones still require their credential).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct SourceToggles {
    pub threatfox: bool,
    pub urlhaus: bool,
    pub malwarebazaar: bool,
    pub otx: bool,
    pub abuseipdb: bool,
    pub virustotal: bool,
    pub greynoise: bool,
    pub shodan: bool,
    pub ransomwhere: bool,
    pub triage: bool,
    pub hybridanalysis: bool,
    pub internetdb: bool,
    pub hashlookup: bool,
    pub blocklistde: bool,
    pub crtsh: bool,
    pub rdap: bool,
}

impl Default for SourceToggles {
    fn default() -> Self {
        Self {
            threatfox: true,
            urlhaus: true,
            malwarebazaar: true,
            otx: true,
            abuseipdb: true,
            virustotal: true,
            greynoise: true,
            shodan: true,
            ransomwhere: true,
            triage: true,
            hybridanalysis: true,
            internetdb: true,
            hashlookup: true,
            blocklistde: true,
            crtsh: true,
            rdap: true,
        }
    }
}

/// Cross-run disk cache settings.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct CacheConfig {
    pub enabled: bool,
    pub ttl_seconds: u64,
    pub dir: String,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ttl_seconds: 3600,
            dir: ".th-cache".to_string(),
        }
    }
}

/// MITRE ATT&CK actor→malware resolution.
///
/// When a `collect <name>` request runs and `<name>` (or an alias, or a G-ID)
/// matches an ATT&CK group, it's resolved against ATT&CK's intrusion-set →
/// software relationships to fan the collect out across the group's malware
/// families — the same trick the hand-curated `Turla` alias entry did, but
/// derived at runtime from the authoritative dataset. This is kind-independent:
/// a bare `collect Wizard Spider` works without `-k actor`, while a real
/// malware-family name matches no group and is left as-is. The 40MB STIX bundle
/// is fetched once, pre-processed into a compact group→families map, and cached
/// to `<cache.dir>/attack-groups.json` with its own long TTL (ATT&CK ships
/// roughly quarterly), independent of the per-response cache toggle.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct AttackConfig {
    /// Resolve actor collects through ATT&CK. When false, actor collects use
    /// only the name itself plus any `[aliases]` entry (the prior behavior).
    pub enabled: bool,
    /// Source of the enterprise ATT&CK STIX bundle.
    pub url: String,
    /// How long the pre-processed group map stays fresh before a re-fetch.
    pub ttl_seconds: u64,
    /// Include `tool` software (e.g. Cobalt Strike, Mimikatz) alongside `malware`.
    /// Off by default: shared post-exploitation tooling pulls in cross-actor
    /// noise, whereas malware families map to an actor more cleanly.
    pub include_tools: bool,
}

impl Default for AttackConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            url: "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json"
                .to_string(),
            ttl_seconds: 7 * 24 * 3600,
            include_tools: false,
        }
    }
}

/// Per-source rate limiting.
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct RateLimitConfig {
    /// Minimum milliseconds between consecutive requests to the same source.
    pub default_ms: u64,
    /// Per-source overrides (lowercase source name → ms). Seeded with
    /// VirusTotal's free-tier pace (4 requests/minute).
    pub per_source: HashMap<String, u64>,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            default_ms: 1000,
            per_source: HashMap::from([("virustotal".to_string(), 15_000)]),
        }
    }
}

/// Seed aliases (carried over from the v1 resolver).
fn default_aliases() -> HashMap<String, Vec<String>> {
    HashMap::from([
        (
            "Lazarus".to_string(),
            vec![
                "Hidden Cobra".to_string(),
                "Zinc".to_string(),
                "Lazarus".to_string(),
            ],
        ),
        (
            "BlackNevas".to_string(),
            vec!["Trigona".to_string(), "BlackNevas".to_string()],
        ),
        // Actor → malware-family fan-out (e.g. Turla → Uroburos/ComRAT/Kazuar) is
        // now derived at runtime from MITRE ATT&CK for any `-k actor` collect;
        // see `crate::attack`. Only add entries here for aliases ATT&CK lacks or
        // gets wrong — curated terms are unioned with the ATT&CK result.
    ])
}

impl Config {
    /// Load from `TH_CONFIG` (if set) or `./threatharvester.toml`, else defaults.
    pub fn load() -> Self {
        let path =
            std::env::var("TH_CONFIG").unwrap_or_else(|_| "threatharvester.toml".to_string());
        Self::from_path(&path).unwrap_or_default()
    }

    /// Load from an explicit path. Returns `None` if missing or invalid.
    pub fn from_path(path: impl AsRef<Path>) -> Option<Self> {
        let text = std::fs::read_to_string(path).ok()?;
        match toml::from_str(&text) {
            Ok(config) => Some(config),
            Err(e) => {
                log::warn!("Invalid config, falling back to defaults: {e}");
                None
            }
        }
    }

    /// Expand an entity name into all search terms, always including the name.
    pub fn resolve_aliases(&self, name: &str) -> Vec<String> {
        let mut terms = self.aliases.get(name).cloned().unwrap_or_default();
        if !terms.iter().any(|t| t == name) {
            terms.push(name.to_string());
        }
        terms
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_enable_all_sources_and_seed_aliases() {
        let c = Config::default();
        assert!(c.sources.threatfox && c.sources.abuseipdb && c.sources.malwarebazaar);
        assert!(c.sources.greynoise && c.sources.shodan);
        assert!(c.sources.blocklistde && c.sources.crtsh && c.sources.rdap);
        assert!(c.aliases.contains_key("Lazarus"));
    }

    #[test]
    fn resolve_aliases_includes_the_name_itself() {
        let c = Config::default();
        assert_eq!(c.resolve_aliases("Unknown"), vec!["Unknown".to_string()]);
        // A curated alias entry fans out while always keeping the name itself.
        let lazarus = c.resolve_aliases("Lazarus");
        assert!(lazarus.contains(&"Lazarus".to_string()));
        assert!(lazarus.contains(&"Zinc".to_string()));
    }

    #[test]
    fn partial_toml_keeps_other_defaults() {
        let c: Config = toml::from_str("[sources]\nurlhaus = false\n").unwrap();
        assert!(!c.sources.urlhaus);
        assert!(c.sources.threatfox); // untouched default
        assert!(c.cache.enabled); // whole [cache] section defaulted
        assert_eq!(c.ratelimit.per_source.get("virustotal"), Some(&15_000)); // seeded
    }

    #[test]
    fn weights_parse_from_toml_and_default_empty() {
        let c: Config = toml::from_str("[weights]\ngreynoise = 0.6\n").unwrap();
        assert_eq!(c.weights.get("greynoise"), Some(&0.6));
        assert!(Config::default().weights.is_empty());
    }

    #[test]
    fn per_source_ratelimit_parses_from_toml() {
        let c: Config = toml::from_str(
            "[ratelimit]\ndefault_ms = 500\n[ratelimit.per_source]\nshodan = 2000\n",
        )
        .unwrap();
        assert_eq!(c.ratelimit.default_ms, 500);
        assert_eq!(c.ratelimit.per_source.get("shodan"), Some(&2000));
    }
}
