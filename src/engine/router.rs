//! Routing: turn a [`Request`] into concurrent calls to only the capable sources,
//! each wrapped with the disk cache and per-source rate limiter.

use crate::attack;
use crate::config::Config;
use crate::model::entity::ThreatEntity;
use crate::model::indicator::{IndicatorType, Observation};
use crate::model::request::{RawIoc, Request};
use crate::modules;
use crate::sources::{Operation, ThreatSource};
use crate::util::{Cache, RateLimiter};
use futures::future::join_all;
use futures::stream::{FuturesUnordered, StreamExt};
use log::{info, warn};
use std::future::Future;

use super::ProgressFn;

/// Drive a set of homogeneous source-call futures concurrently, reporting one
/// [`QueryProgress`](super::QueryProgress) tick per completion, and return their
/// flattened observations. Behaves like `join_all` + flatten when `progress` is
/// `None`; the only difference is that results are collected as each future
/// finishes rather than all at once.
async fn drive<F>(futures: Vec<F>, progress: Option<&ProgressFn<'_>>) -> Vec<Observation>
where
    F: Future<Output = Vec<Observation>>,
{
    let total = futures.len();
    if let Some(p) = progress {
        p(super::QueryProgress { done: 0, total });
    }
    let mut stream: FuturesUnordered<F> = futures.into_iter().collect();
    let mut out = Vec::new();
    let mut done = 0;
    while let Some(obs) = stream.next().await {
        out.extend(obs);
        done += 1;
        if let Some(p) = progress {
            p(super::QueryProgress { done, total });
        }
    }
    out
}

/// Dispatch a request to every capable source concurrently and return the
/// flattened observations. Source errors are logged and skipped. When `progress`
/// is set, each completed source call ticks it (drives the TUI's query gauge).
pub async fn dispatch(
    sources: &[Box<dyn ThreatSource>],
    request: &Request,
    config: &Config,
    cache: &Cache,
    limiter: &RateLimiter,
    progress: Option<&ProgressFn<'_>>,
) -> Vec<Observation> {
    match request {
        Request::Enrich(raw) => {
            let Some(det) = modules::detect(&raw.value) else {
                warn!(
                    "Could not classify IOC '{}'; no module recognized it.",
                    raw.value
                );
                return Vec::new();
            };
            info!("Classified '{}' as {:?}", det.canonical, det.indicator_type);
            let ioc = RawIoc::new(det.canonical);
            let ty = det.indicator_type;

            let futures: Vec<_> = sources
                .iter()
                .filter(|s| s.capabilities().serves(&ty, Operation::Lookup))
                .map(|s| lookup_cached(s.as_ref(), &ioc, &ty, cache, limiter))
                .collect();
            drive(futures, progress).await
        }

        Request::Collect { entity, filters } => {
            // Expand aliases into concrete entities (one search per term).
            let mut terms = config.resolve_aliases(&entity.name);
            // If the name matches a known ATT&CK group, fan out across the
            // malware families attributed to it — sample feeds tag by family,
            // not by group label. This fires regardless of `--kind`, so a bare
            // `collect Wizard Spider` works; a real malware-family name matches
            // no group and is left untouched. Failure degrades to the terms above.
            for family in attack::families_for_actor(&entity.name, &config.attack, cache.dir()).await
            {
                if !terms.iter().any(|t| t.eq_ignore_ascii_case(&family)) {
                    terms.push(family);
                }
            }
            info!("Collecting '{}' via terms: {:?}", entity.name, terms);
            let entities: Vec<ThreatEntity> = terms
                .into_iter()
                .map(|name| ThreatEntity::new(name, entity.kind))
                .collect();

            let mut futures = Vec::new();
            for source in sources {
                if source.capabilities().supports(Operation::Search) {
                    for ent in &entities {
                        futures.push(search_cached(source.as_ref(), ent, filters, cache, limiter));
                    }
                }
            }
            drive(futures, progress).await
        }
    }
}

/// Fan out a recency feed across every source that offers one, returning the
/// flattened recent observations. Used by the trends utility to discover which
/// families are active without a named entity to search for.
pub async fn feed(
    sources: &[Box<dyn ThreatSource>],
    days: u32,
    cache: &Cache,
    limiter: &RateLimiter,
) -> Vec<Observation> {
    let futures = sources
        .iter()
        .filter(|s| s.capabilities().supports(Operation::Feed))
        .map(|s| feed_cached(s.as_ref(), days, cache, limiter));
    flatten(join_all(futures).await)
}

/// Feed call wrapped with cache lookup + rate limiting.
async fn feed_cached(
    source: &dyn ThreatSource,
    days: u32,
    cache: &Cache,
    limiter: &RateLimiter,
) -> Vec<Observation> {
    let key = format!("{}|feed|{days}", source.name());
    if let Some(hit) = cache.get(&key) {
        return hit;
    }
    limiter.acquire(source.name()).await;
    match source.feed(days).await {
        Ok(obs) => {
            cache.put(&key, &obs);
            obs
        }
        Err(e) => {
            warn!("{} feed error: {e:#}", source.name());
            Vec::new()
        }
    }
}

/// Enrichment call wrapped with cache lookup + rate limiting.
async fn lookup_cached(
    source: &dyn ThreatSource,
    ioc: &RawIoc,
    ty: &IndicatorType,
    cache: &Cache,
    limiter: &RateLimiter,
) -> Vec<Observation> {
    let key = format!("{}|lookup|{}|{}", source.name(), ty.as_tag(), ioc.value);
    if let Some(hit) = cache.get(&key) {
        return hit;
    }
    limiter.acquire(source.name()).await;
    match source.lookup(ioc, ty).await {
        Ok(obs) => {
            cache.put(&key, &obs);
            obs
        }
        Err(e) => {
            warn!("{} lookup error: {e:#}", source.name());
            Vec::new()
        }
    }
}

/// Collection call wrapped with cache lookup + rate limiting.
async fn search_cached(
    source: &dyn ThreatSource,
    entity: &ThreatEntity,
    filters: &crate::model::request::Filters,
    cache: &Cache,
    limiter: &RateLimiter,
) -> Vec<Observation> {
    // The limit is part of the key: a run capped at 10 must not satisfy a
    // later uncapped run from cache.
    let limit = filters
        .max_results
        .map_or("max".to_string(), |n| n.to_string());
    let key = format!("{}|search|{}|{limit}", source.name(), entity.name);
    if let Some(hit) = cache.get(&key) {
        return hit;
    }
    limiter.acquire(source.name()).await;
    match source.search(entity, filters).await {
        Ok(obs) => {
            cache.put(&key, &obs);
            obs
        }
        Err(e) => {
            warn!("{} search error: {e:#}", source.name());
            Vec::new()
        }
    }
}

fn flatten(results: Vec<Vec<Observation>>) -> Vec<Observation> {
    results.into_iter().flatten().collect()
}
