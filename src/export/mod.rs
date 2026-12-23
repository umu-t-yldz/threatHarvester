//! Output adapters: JSON, CSV, STIX 2.1, MISP, and plain text.
//!
//! The lean internal model maps cleanly onto STIX Cyber-observable / Indicator
//! SDOs and MISP attributes, so these adapters stay thin. `text` is the rawest:
//! just the IOC values, one per line, for blocklists and watchlist imports.

mod csv;
mod json;
mod misp;
mod stix;
mod text;

use crate::model::indicator::Indicator;
use anyhow::Result;
use std::str::FromStr;

/// Supported output formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Json,
    Csv,
    Stix,
    Misp,
    /// One indicator value per line, nothing else.
    Text,
}

impl Format {
    /// File extension to use for this format's default output name.
    pub fn ext(&self) -> &'static str {
        match self {
            Format::Json => "json",
            Format::Csv => "csv",
            Format::Stix => "stix.json",
            Format::Misp => "misp.json",
            Format::Text => "txt",
        }
    }
}

impl FromStr for Format {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.to_lowercase().as_str() {
            "json" => Ok(Format::Json),
            "csv" => Ok(Format::Csv),
            "stix" | "stix2" | "stix2.1" => Ok(Format::Stix),
            "misp" => Ok(Format::Misp),
            "txt" | "text" | "list" | "plain" | "lines" => Ok(Format::Text),
            other => {
                anyhow::bail!("unknown output format '{other}' (json|csv|stix|misp|txt)")
            }
        }
    }
}

/// Render indicators in the requested format.
pub fn render(indicators: &[Indicator], format: Format) -> Result<String> {
    match format {
        Format::Json => json::render(indicators),
        Format::Csv => Ok(csv::render(indicators)),
        Format::Stix => stix::render(indicators),
        Format::Misp => misp::render(indicators),
        Format::Text => Ok(text::render(indicators)),
    }
}
