//! Orchestration.
//!
//! The engine takes a [`Request`], routes it through the IOC-type modules to the
//! set of capable sources (see [`router`]), fans out concurrently — each call
//! wrapped with the disk cache and per-source rate limiter — and aggregates the
//! returned observations into consensus-scored indicators (see [`aggregate`]).

mod aggregate;
mod download;
mod router;
mod score;
mod trends;

pub use download::{repack_file, DownloadReport, Outcome, RepackOutcome, SampleRef};
pub use trends::FamilyTrend;

use crate::config::Config;
use crate::model::entity::{EntityKind, ThreatEntity};
use crate::model::indicator::Indicator;
use crate::model::request::{Filters, Request};
use crate::sources::ThreatSource;
use crate::util::{Cache, RateLimiter};
use anyhow::Result;
use std::path::Path;

/// Progress of an in-flight query, streamed as each unit of work completes: for
/// a single `collect`/`enrich` a unit is one source call; for a trending collect
/// it is one family. `total` is 0 until the fan-out width is known.
#[derive(Clone, Copy, Debug, Default)]
pub struct QueryProgress {
    pub done: usize,
    pub total: usize,
}

/// A synchronous sink the engine calls once per completed unit of work. Boxed as
/// a trait object so callers (the TUI) can forward each tick onto their channel
/// without the engine depending on any particular transport.
pub type ProgressFn<'a> = dyn Fn(QueryProgress) + Send + Sync + 'a;

/// The orchestrator: holds the active sources, config, cache, and rate limiter.
pub struct Engine {
    sources: Vec<Box<dyn ThreatSource>>,
    config: Config,
    cache: Cache,
    limiter: RateLimiter,
}

impl Engine {
    pub fn new(sources: Vec<Box<dyn ThreatSource>>, config: Config) -> Self {
        let cache = Cache::new(
            config.cache.dir.clone(),
            config.cache.ttl_seconds,
            config.cache.enabled,
        );
        let limiter = RateLimiter::with_overrides(
            config.ratelimit.default_ms,
            config.ratelimit.per_source.clone(),
        );
        Self {
            sources,
            config,
            cache,
            limiter,
        }
    }

    /// Run a request end-to-end: route → fan out (cache + rate limit) →
    /// aggregate → apply a Collect request's result filters (tag/type/confidence).
    pub async fn run(&self, request: Request) -> Result<Vec<Indicator>> {
        self.run_with_progress(request, None).await
    }

    /// Like [`run`](Self::run), but reports fan-out progress to `progress` (one
    /// tick per source call as it completes). Used by the TUI to drive a live
    /// gauge during a slow `collect`; `run` is the same call with no reporter.
    pub async fn run_with_progress(
        &self,
        request: Request,
        progress: Option<&ProgressFn<'_>>,
    ) -> Result<Vec<Indicator>> {
        let filters = match &request {
            Request::Collect { filters, .. } => Some(filters.clone()),
            _ => None,
        };
        let observations = router::dispatch(
            &self.sources,
            &request,
            &self.config,
            &self.cache,
            &self.limiter,
            progress,
        )
        .await;
        let mut indicators = aggregate::aggregate(observations, &self.config.weights);
        if let Some(f) = filters {
            indicators.retain(|ind| f.keeps(ind));
            f.finalize(&mut indicators);
        }
        Ok(indicators)
    }

    /// Discover which malware families / C2 labels are active right now by
    /// ranking every source's recent-IOC feed (last `days`). Returns the labels
    /// most-active first — each name is ready to feed into a `collect`. Empty
    /// when no enabled source offers a feed (currently ThreatFox).
    pub async fn trends(&self, days: u32) -> Result<Vec<FamilyTrend>> {
        let observations = router::feed(&self.sources, days, &self.cache, &self.limiter).await;
        Ok(trends::rank(observations))
    }

    /// Collect across an explicit set of entity names — e.g. the top trending
    /// families — instead of one. Each name is fanned out through the normal
    /// source routing (so aliases and ATT&CK expansion still apply per name),
    /// and every source's observations are aggregated *together*, so consensus
    /// scoring spans the whole set. The one `filters` is applied to the merged
    /// result the same way a single `collect` applies it.
    pub async fn collect_named(&self, names: &[String], filters: Filters) -> Result<Vec<Indicator>> {
        self.collect_named_with_progress(names, filters, None).await
    }

    /// Like [`collect_named`](Self::collect_named), but ticks `progress` once per
    /// family as its fan-out completes (so a trending collect across N families
    /// shows an N-step gauge in the TUI).
    pub async fn collect_named_with_progress(
        &self,
        names: &[String],
        filters: Filters,
        progress: Option<&ProgressFn<'_>>,
    ) -> Result<Vec<Indicator>> {
        let total = names.len();
        if let Some(p) = progress {
            p(QueryProgress { done: 0, total });
        }
        let mut observations = Vec::new();
        for (i, name) in names.iter().enumerate() {
            let request = Request::Collect {
                entity: ThreatEntity::new(name.clone(), EntityKind::MalwareFamily),
                filters: filters.clone(),
            };
            // Inner fan-out reports nothing; progress here is at family granularity.
            let obs = router::dispatch(
                &self.sources,
                &request,
                &self.config,
                &self.cache,
                &self.limiter,
                None,
            )
            .await;
            observations.extend(obs);
            if let Some(p) = progress {
                p(QueryProgress {
                    done: i + 1,
                    total,
                });
            }
        }
        let mut indicators = aggregate::aggregate(observations, &self.config.weights);
        indicators.retain(|ind| filters.keeps(ind));
        filters.finalize(&mut indicators);
        Ok(indicators)
    }

    /// The cache directory, so callers can consult the ATT&CK group map (written
    /// there during a collect) when classifying a download's target folder.
    pub fn cache_dir(&self) -> &Path {
        self.cache.dir()
    }

    /// Download raw malware samples into `dir`, filed by detection month
    /// (`YYYY/MM/`), optionally extracting each from its archive.
    pub async fn download(
        &self,
        items: &[SampleRef],
        dir: &Path,
        extract: bool,
    ) -> Vec<DownloadReport> {
        download::download(&self.sources, items, dir, extract, &self.limiter).await
    }
}
