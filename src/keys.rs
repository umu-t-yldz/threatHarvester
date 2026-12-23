//! API-key management shared by the CLI, TUI, and web dashboard.
//!
//! Keys are read from environment variables (loaded from a `.env` file at
//! startup by `dotenv`). This module owns the source↔env-var table, reports the
//! current status (masked, never echoing a full secret), and upserts a key into
//! `.env` so it can be set from any front-end without hand-editing the file.
//! Setting a key also updates the current process's environment, so a rebuilt
//! engine picks it up immediately — no restart.

use std::io;
use std::path::{Path, PathBuf};

/// One credential the tool understands.
pub struct KeySpec {
    /// Stable, lowercase identifier used on the command line and in the API.
    pub slug: &'static str,
    /// The environment variable the source reads it from.
    pub env: &'static str,
    /// Human-readable name for display.
    pub label: &'static str,
}

/// Every API key the sources read, in display order. Mirrors the `from_env`
/// variable names in `src/sources/*` and the `.env.example` template.
pub const KEYS: &[KeySpec] = &[
    KeySpec {
        slug: "abuse-ch",
        env: "ABUSE_CH_AUTH_KEY",
        label: "abuse.ch (ThreatFox / URLhaus / MalwareBazaar)",
    },
    KeySpec {
        slug: "otx",
        env: "OTX_API_KEY",
        label: "AlienVault OTX",
    },
    KeySpec {
        slug: "abuseipdb",
        env: "ABUSEIPDB_API_KEY",
        label: "AbuseIPDB",
    },
    KeySpec {
        slug: "virustotal",
        env: "VT_API_KEY",
        label: "VirusTotal",
    },
    KeySpec {
        slug: "greynoise",
        env: "GREYNOISE_API_KEY",
        label: "GreyNoise",
    },
    KeySpec {
        slug: "shodan",
        env: "SHODAN_API_KEY",
        label: "Shodan",
    },
    KeySpec {
        slug: "triage",
        env: "TRIAGE_API_KEY",
        label: "Triage",
    },
    KeySpec {
        slug: "hybrid-analysis",
        env: "HYBRID_ANALYSIS_KEY",
        label: "Hybrid Analysis",
    },
];

/// Look up a key spec by its slug (case-insensitive).
pub fn find(slug: &str) -> Option<&'static KeySpec> {
    KEYS.iter().find(|k| k.slug.eq_ignore_ascii_case(slug.trim()))
}

/// The `.env` file keys are written to — loaded by `dotenv` from the working
/// directory at startup.
pub fn dotenv_path() -> PathBuf {
    PathBuf::from(".env")
}

/// The current status of one key, for display. Never carries the raw secret.
pub struct KeyStatus {
    pub slug: &'static str,
    pub label: &'static str,
    pub env: &'static str,
    /// Whether the variable is set to a non-empty value.
    pub set: bool,
    /// A masked preview (e.g. `••••••abc`), empty when unset.
    pub masked: String,
}

/// Snapshot every known key's status from the current environment.
pub fn statuses() -> Vec<KeyStatus> {
    KEYS.iter()
        .map(|k| {
            let val = std::env::var(k.env).ok().filter(|v| !v.is_empty());
            KeyStatus {
                slug: k.slug,
                label: k.label,
                env: k.env,
                set: val.is_some(),
                masked: val.as_deref().map(mask).unwrap_or_default(),
            }
        })
        .collect()
}

/// Mask a secret for display: a fixed-width dot prefix (so the real length is
/// not leaked) plus the last few characters for recognizability. Very short
/// values are fully hidden.
pub fn mask(secret: &str) -> String {
    let n = secret.chars().count();
    if n <= 4 {
        "•".repeat(n.max(1))
    } else {
        let tail: String = secret.chars().skip(n - 3).collect();
        format!("{}{tail}", "•".repeat(6))
    }
}

/// Set `spec`'s key: upsert `ENV=value` into the `.env` file at `path` (creating
/// it if absent, preserving every other line), then export it into the current
/// process so a freshly built engine sees it without a restart.
///
/// The value is trimmed; an empty or multi-line value is rejected (a stray
/// newline would corrupt the file and silently truncate the key).
pub fn set(spec: &KeySpec, value: &str, path: &Path) -> io::Result<()> {
    let value = value.trim();
    if value.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "key value is empty",
        ));
    }
    if value.contains(['\n', '\r']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "key value must be a single line",
        ));
    }

    let assignment = format!("{}={value}", spec.env);
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let mut out = String::with_capacity(existing.len() + assignment.len() + 1);
    let mut replaced = false;
    for line in existing.lines() {
        // Replace an existing *active* assignment of this variable; leave
        // comments (e.g. the `.env.example` placeholder `# FOO=...`) untouched.
        if !replaced && is_assignment_of(line, spec.env) {
            out.push_str(&assignment);
            out.push('\n');
            replaced = true;
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    if !replaced {
        out.push_str(&assignment);
        out.push('\n');
    }
    std::fs::write(path, out)?;
    std::env::set_var(spec.env, value);
    Ok(())
}

/// Does `line` actively assign `env` (i.e. `ENV=…`, ignoring leading spaces but
/// not a leading `#`)? Used so we overwrite a live key but not a commented one.
fn is_assignment_of(line: &str, env: &str) -> bool {
    line.trim_start()
        .strip_prefix(env)
        .is_some_and(|rest| rest.starts_with('='))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_is_case_insensitive_and_unknown_is_none() {
        assert_eq!(find("hybrid-analysis").unwrap().env, "HYBRID_ANALYSIS_KEY");
        assert_eq!(find("Hybrid-Analysis").unwrap().slug, "hybrid-analysis");
        assert!(find("nope").is_none());
    }

    #[test]
    fn mask_hides_length_and_keeps_a_tail() {
        assert_eq!(mask("sk_live_abcdef"), "••••••def");
        // Short secrets reveal nothing.
        assert_eq!(mask("ab"), "••");
        assert_eq!(mask(""), "•");
    }

    #[test]
    fn is_assignment_matches_active_not_commented() {
        assert!(is_assignment_of("VT_API_KEY=abc", "VT_API_KEY"));
        assert!(is_assignment_of("  VT_API_KEY=abc", "VT_API_KEY"));
        assert!(!is_assignment_of("# VT_API_KEY=abc", "VT_API_KEY"));
        assert!(!is_assignment_of("VT_API_KEY_EXTRA=abc", "VT_API_KEY"));
    }

    #[test]
    fn set_appends_then_upserts_preserving_other_lines() {
        let dir = std::env::temp_dir().join("th-keys-test");
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join(".env");
        let _ = std::fs::remove_file(&path);

        // Seed with an unrelated line and a commented placeholder.
        std::fs::write(&path, "OTHER=keep-me\n# VT_API_KEY=placeholder\n").unwrap();
        let spec = find("virustotal").unwrap();

        set(spec, "first-value", &path).unwrap();
        let body = std::fs::read_to_string(&path).unwrap();
        assert!(body.contains("OTHER=keep-me")); // untouched
        assert!(body.contains("# VT_API_KEY=placeholder")); // comment preserved
        assert!(body.contains("VT_API_KEY=first-value")); // appended active line
        assert_eq!(std::env::var("VT_API_KEY").unwrap(), "first-value");

        // Setting again upserts the active line rather than duplicating it.
        set(spec, "second-value", &path).unwrap();
        let body = std::fs::read_to_string(&path).unwrap();
        assert_eq!(body.matches("VT_API_KEY=second-value").count(), 1);
        assert!(!body.contains("VT_API_KEY=first-value"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn set_rejects_empty_and_multiline() {
        let path = std::env::temp_dir().join("th-keys-reject.env");
        let spec = find("shodan").unwrap();
        assert!(set(spec, "   ", &path).is_err());
        assert!(set(spec, "line1\nline2", &path).is_err());
    }
}
