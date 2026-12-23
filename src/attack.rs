//! MITRE ATT&CK actor → malware resolution.
//!
//! Open sample feeds (MalwareBazaar, ThreatFox) index by malware *family*, not by
//! human APT-group label, so `collect "Wizard Spider" -k actor` finds little on
//! its own. This module bridges that gap: it maps a group name/alias/G-ID to the
//! malware families ATT&CK attributes to it, and the router fans the collect out
//! across those families.
//!
//! The 40MB enterprise STIX bundle is fetched once and boiled down to a compact
//! [`GroupMap`] (group → families), which is cached to disk with a long TTL. The
//! network-free halves — [`build_map`] (STIX → map) and [`GroupMap::families_for`]
//! (map → families) — are unit-tested directly.

use crate::config::AttackConfig;
use log::{debug, info, warn};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The file (under the cache dir) holding the pre-processed group map.
const MAP_FILE: &str = "attack-groups.json";

/// A single ATT&CK group reduced to what resolution needs: the terms it answers
/// to (primary name, aliases, and G-ID) and the malware families it uses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupEntry {
    /// ATT&CK group id, e.g. `G0102`.
    pub id: String,
    /// Names this group is known by — primary name plus aliases. Matched
    /// case-insensitively against the user's input, as is [`Self::id`].
    pub names: Vec<String>,
    /// Malware (and optionally tool) family names attributed to the group.
    pub malware: Vec<String>,
}

/// The pre-processed, cacheable map of every non-revoked ATT&CK group.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupMap {
    pub groups: Vec<GroupEntry>,
}

impl GroupMap {
    /// The malware families ATT&CK attributes to `actor`, matched against each
    /// group's names and G-ID case-insensitively. Empty when the actor is
    /// unknown or has no attributed families. The actor name itself is *not*
    /// included — the caller already searches for it.
    pub fn families_for(&self, actor: &str) -> Vec<String> {
        let needle = actor.trim().to_lowercase();
        self.groups
            .iter()
            .find(|g| {
                g.id.eq_ignore_ascii_case(&needle)
                    || g.names.iter().any(|n| n.to_lowercase() == needle)
            })
            .map(|g| g.malware.clone())
            .unwrap_or_default()
    }
}

/// The on-disk cache envelope: the map plus when it was fetched.
#[derive(Serialize, Deserialize)]
struct Cached {
    stored_at: u64,
    map: GroupMap,
}

/// Resolve `actor` to its ATT&CK malware families, using the disk-cached group
/// map (fetching + rebuilding it when absent or stale). On any failure — network,
/// parse, disabled — this logs and returns an empty list, so an actor collect
/// gracefully falls back to the name/alias search it did before.
pub async fn families_for_actor(actor: &str, cfg: &AttackConfig, cache_dir: &Path) -> Vec<String> {
    if !cfg.enabled {
        return Vec::new();
    }
    let map = match load_or_fetch(cfg, cache_dir).await {
        Some(m) => m,
        None => return Vec::new(),
    };
    let families = map.families_for(actor);
    if families.is_empty() {
        debug!("ATT&CK: no families attributed to actor '{actor}'");
    } else {
        info!(
            "ATT&CK: '{actor}' → {} malware families: {:?}",
            families.len(),
            families
        );
    }
    families
}

/// Return the cached group map if fresh, otherwise fetch the STIX bundle, build
/// the map, cache it, and return it. `None` on unrecoverable failure.
async fn load_or_fetch(cfg: &AttackConfig, cache_dir: &Path) -> Option<GroupMap> {
    let path = cache_dir.join(MAP_FILE);
    if let Some(map) = read_fresh(&path, cfg.ttl_seconds) {
        debug!("ATT&CK: using cached group map ({} groups)", map.groups.len());
        return Some(map);
    }

    info!("ATT&CK: fetching enterprise bundle from {}", cfg.url);
    let bundle = fetch_bundle(&cfg.url).await?;
    let map = build_map(&bundle, cfg.include_tools);
    info!("ATT&CK: built group map ({} groups)", map.groups.len());
    write_cache(&path, &map);
    Some(map)
}

/// Read and validate the cached map, returning it only if present and unexpired.
fn read_fresh(path: &Path, ttl_seconds: u64) -> Option<GroupMap> {
    let text = std::fs::read_to_string(path).ok()?;
    let cached: Cached = serde_json::from_str(&text).ok()?;
    if now_secs().saturating_sub(cached.stored_at) > ttl_seconds {
        return None;
    }
    Some(cached.map)
}

/// Persist the map to disk (best-effort; failures are logged, not fatal).
fn write_cache(path: &Path, map: &GroupMap) {
    if let Some(parent) = path.parent() {
        if std::fs::create_dir_all(parent).is_err() {
            return;
        }
    }
    let cached = Cached {
        stored_at: now_secs(),
        map: map.clone(),
    };
    match serde_json::to_string(&cached) {
        Ok(text) => {
            if let Err(e) = std::fs::write(path, text) {
                warn!("ATT&CK: could not cache group map: {e}");
            }
        }
        Err(e) => warn!("ATT&CK: could not serialize group map: {e}"),
    }
}

/// Download and parse the STIX bundle. The bundle is large (~40MB), so this uses
/// a dedicated client with a generous timeout rather than the 30s source client.
async fn fetch_bundle(url: &str) -> Option<Bundle> {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(180))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            warn!("ATT&CK: could not build HTTP client: {e}");
            return None;
        }
    };
    match client.get(url).send().await {
        Ok(resp) if resp.status().is_success() => match resp.json::<Bundle>().await {
            Ok(b) => Some(b),
            Err(e) => {
                warn!("ATT&CK: could not parse STIX bundle: {e}");
                None
            }
        },
        Ok(resp) => {
            warn!("ATT&CK: fetch returned HTTP {}", resp.status());
            None
        }
        Err(e) => {
            warn!("ATT&CK: fetch failed: {e}");
            None
        }
    }
}

// --- STIX shapes (only the fields resolution needs) -------------------------

#[derive(Deserialize)]
struct Bundle {
    #[serde(default)]
    objects: Vec<StixObject>,
}

/// A permissive view over any STIX object; the fields present depend on `type`.
#[derive(Deserialize)]
struct StixObject {
    #[serde(rename = "type")]
    otype: String,
    id: String,
    #[serde(default)]
    name: Option<String>,
    /// Present on `intrusion-set` (and includes the primary name).
    #[serde(default)]
    aliases: Vec<String>,
    #[serde(default)]
    external_references: Vec<ExtRef>,
    // Relationship fields.
    #[serde(default)]
    relationship_type: Option<String>,
    #[serde(default)]
    source_ref: Option<String>,
    #[serde(default)]
    target_ref: Option<String>,
    // Lifecycle: skip anything ATT&CK has retired.
    #[serde(default)]
    revoked: bool,
    #[serde(default, rename = "x_mitre_deprecated")]
    deprecated: bool,
}

impl StixObject {
    fn is_live(&self) -> bool {
        !self.revoked && !self.deprecated
    }

    /// The `mitre-attack` external id (e.g. `G0102`, `S0446`), if any.
    fn attack_id(&self) -> Option<&str> {
        self.external_references
            .iter()
            .find(|r| r.source_name.as_deref() == Some("mitre-attack"))
            .and_then(|r| r.external_id.as_deref())
    }
}

#[derive(Deserialize)]
struct ExtRef {
    #[serde(default)]
    source_name: Option<String>,
    #[serde(default)]
    external_id: Option<String>,
}

/// Boil a STIX bundle down to the compact group map: for each live
/// `intrusion-set`, the malware (and, if `include_tools`, tool) families it
/// `uses`, resolved through the bundle's relationship objects.
fn build_map(bundle: &Bundle, include_tools: bool) -> GroupMap {
    use std::collections::HashMap;

    // id → group entry under construction (malware filled in during pass 2).
    let mut groups: HashMap<&str, GroupEntry> = HashMap::new();
    // software id → display name, for the family types we care about.
    let mut software: HashMap<&str, &str> = HashMap::new();

    for obj in &bundle.objects {
        if !obj.is_live() {
            continue;
        }
        match obj.otype.as_str() {
            "intrusion-set" => {
                let mut names = obj.aliases.clone();
                if let Some(n) = &obj.name {
                    if !names.iter().any(|a| a == n) {
                        names.push(n.clone());
                    }
                }
                let id = obj.attack_id().unwrap_or(&obj.id).to_string();
                groups.insert(
                    &obj.id,
                    GroupEntry {
                        id,
                        names,
                        malware: Vec::new(),
                    },
                );
            }
            "malware" => {
                if let Some(n) = &obj.name {
                    software.insert(&obj.id, n);
                }
            }
            "tool" if include_tools => {
                if let Some(n) = &obj.name {
                    software.insert(&obj.id, n);
                }
            }
            _ => {}
        }
    }

    // Pass 2: wire "uses" edges from groups to the software we kept.
    for obj in &bundle.objects {
        if obj.otype != "relationship" || obj.relationship_type.as_deref() != Some("uses") {
            continue;
        }
        let (Some(src), Some(tgt)) = (obj.source_ref.as_deref(), obj.target_ref.as_deref()) else {
            continue;
        };
        if let (Some(group), Some(fam)) = (groups.get_mut(src), software.get(tgt)) {
            let fam = fam.to_string();
            if !group.malware.contains(&fam) {
                group.malware.push(fam);
            }
        }
    }

    let mut groups: Vec<GroupEntry> = groups
        .into_values()
        .filter(|g| !g.malware.is_empty())
        .collect();
    groups.sort_by(|a, b| a.id.cmp(&b.id));
    GroupMap { groups }
}

/// Whether `name` matches a group in the on-disk map — used to file a collect's
/// downloads under `-Actor/` when the name is really an APT group, even if it
/// was collected at the default `malware` kind. Reads the cached map only (no
/// fetch) and ignores its TTL, since group membership doesn't expire in a way
/// that matters here. Returns `false` when the map is absent (ATT&CK disabled or
/// not yet fetched), so classification falls back to the kind the user declared.
pub fn is_known_group(name: &str, cache_dir: &Path) -> bool {
    let path = cache_dir.join(MAP_FILE);
    let Ok(text) = std::fs::read_to_string(path) else {
        return false;
    };
    match serde_json::from_str::<Cached>(&text) {
        Ok(cached) => !cached.map.families_for(name).is_empty(),
        Err(_) => false,
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A miniature STIX bundle: one group (Wizard Spider / G0102) that uses one
    /// malware (Ryuk) and one tool (Cobalt Strike), plus a revoked group that
    /// must be excluded.
    const SAMPLE: &str = r#"{
        "type": "bundle",
        "objects": [
            {
                "type": "intrusion-set",
                "id": "intrusion-set--111",
                "name": "Wizard Spider",
                "aliases": ["Wizard Spider", "UNC1878", "TEMP.MixMaster"],
                "external_references": [
                    {"source_name": "mitre-attack", "external_id": "G0102"}
                ]
            },
            {
                "type": "intrusion-set",
                "id": "intrusion-set--999",
                "name": "Old Dead Group",
                "revoked": true,
                "external_references": [
                    {"source_name": "mitre-attack", "external_id": "G0999"}
                ]
            },
            {
                "type": "malware",
                "id": "malware--aaa",
                "name": "Ryuk",
                "external_references": [
                    {"source_name": "mitre-attack", "external_id": "S0446"}
                ]
            },
            {
                "type": "malware",
                "id": "malware--dep",
                "name": "DeprecatedThing",
                "x_mitre_deprecated": true
            },
            {
                "type": "tool",
                "id": "tool--bbb",
                "name": "Cobalt Strike"
            },
            {
                "type": "relationship",
                "id": "relationship--1",
                "relationship_type": "uses",
                "source_ref": "intrusion-set--111",
                "target_ref": "malware--aaa"
            },
            {
                "type": "relationship",
                "id": "relationship--2",
                "relationship_type": "uses",
                "source_ref": "intrusion-set--111",
                "target_ref": "tool--bbb"
            },
            {
                "type": "relationship",
                "id": "relationship--3",
                "relationship_type": "attributed-to",
                "source_ref": "intrusion-set--111",
                "target_ref": "malware--aaa"
            }
        ]
    }"#;

    fn sample_map(include_tools: bool) -> GroupMap {
        let bundle: Bundle = serde_json::from_str(SAMPLE).unwrap();
        build_map(&bundle, include_tools)
    }

    #[test]
    fn build_map_extracts_used_malware_only() {
        let map = sample_map(false);
        assert_eq!(map.groups.len(), 1); // revoked group dropped
        let g = &map.groups[0];
        assert_eq!(g.id, "G0102");
        assert_eq!(g.malware, vec!["Ryuk"]); // tool excluded, deprecated excluded
    }

    #[test]
    fn include_tools_adds_tool_software() {
        let map = sample_map(true);
        let g = &map.groups[0];
        assert!(g.malware.contains(&"Ryuk".to_string()));
        assert!(g.malware.contains(&"Cobalt Strike".to_string()));
    }

    #[test]
    fn resolves_by_name_alias_and_gid_case_insensitively() {
        let map = sample_map(false);
        assert_eq!(map.families_for("Wizard Spider"), vec!["Ryuk"]);
        assert_eq!(map.families_for("wizard spider"), vec!["Ryuk"]);
        assert_eq!(map.families_for("UNC1878"), vec!["Ryuk"]);
        assert_eq!(map.families_for("g0102"), vec!["Ryuk"]);
    }

    #[test]
    fn unknown_actor_resolves_to_nothing() {
        let map = sample_map(false);
        assert!(map.families_for("Totally Unknown").is_empty());
    }

    #[test]
    fn revoked_group_is_not_resolvable() {
        let map = sample_map(false);
        assert!(map.families_for("Old Dead Group").is_empty());
        assert!(map.families_for("G0999").is_empty());
    }

    #[test]
    fn is_known_group_reads_the_cached_map() {
        // Write a cached map to a scratch dir, then probe it the way download
        // classification does.
        let dir = std::env::temp_dir().join("th-attack-test-cache");
        let _ = std::fs::create_dir_all(&dir);
        let cached = Cached {
            stored_at: now_secs(),
            map: sample_map(false),
        };
        std::fs::write(dir.join(MAP_FILE), serde_json::to_string(&cached).unwrap()).unwrap();

        assert!(is_known_group("Wizard Spider", &dir));
        assert!(is_known_group("g0102", &dir)); // by G-ID, case-insensitive
        assert!(!is_known_group("Conti", &dir)); // a family, not a group
        assert!(!is_known_group("Nonexistent", std::path::Path::new("/no/such/dir")));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
