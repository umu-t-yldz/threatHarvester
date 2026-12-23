//! Local web dashboard + REST API over the same engine the CLI uses.
//!
//! Binds to loopback only: the server holds API keys and reaches live-malware
//! sources, so it must never be exposed. Query surface is read-only — enrich,
//! collect, and a source listing; sample downloading is deliberately CLI/TUI-only.
//! The one write endpoint is `/api/keys`, which stores an API key to `.env` and
//! rebuilds the engine; it's acceptable only because the bind is loopback-only,
//! and responses mask every secret.
//!
//! The single-page dashboard (embedded `web/index.html`) renders the
//! consensus-scored results as a table and draws each indicator's IOA layer —
//! relationship edges and ATT&CK techniques — as an interactive graph.

use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::Html,
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::sync::Arc;
use threat_harvester::config::Config;
use threat_harvester::engine::Engine;
use threat_harvester::model::entity::ThreatEntity;
use threat_harvester::model::indicator::Indicator;
use threat_harvester::model::request::{since_days_ago, Filters, RawIoc, Request};
use threat_harvester::sources::{self, ThreatSource};
use threat_harvester::keys;
use tokio::sync::RwLock;

#[derive(Clone)]
struct AppState {
    /// The engine + its source list, behind a lock so setting an API key can
    /// rebuild them live (a new key activates its source without a restart).
    live: Arc<RwLock<Live>>,
    /// Retained to rebuild `live` when a key changes.
    config: Arc<Config>,
}

/// The rebuildable half of the server state.
struct Live {
    engine: Arc<Engine>,
    sources: Arc<Vec<SourceInfo>>,
}

/// Build the engine + source list from config (reads current env for API keys).
fn build_live(config: &Config) -> Live {
    let built = sources::from_config(config);
    Live {
        sources: Arc::new(source_info(&built)),
        engine: Arc::new(Engine::new(built, config.clone())),
    }
}

/// Build the engine from config and serve the dashboard + API on `addr`.
pub async fn serve(config: Config, addr: SocketAddr) -> anyhow::Result<()> {
    let config = Arc::new(config);
    let live = Arc::new(RwLock::new(build_live(&config)));
    let state = AppState { live, config };

    let app = Router::new()
        .route("/", get(|| async { Html(include_str!("web/index.html")) }))
        .route("/api/sources", get(list_sources))
        .route("/api/enrich", post(enrich))
        .route("/api/collect", get(collect))
        .route("/api/keys", get(list_keys).post(set_key))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!("ThreatHarvester dashboard on http://{addr}  (Ctrl-C to stop)");
    axum::serve(listener, app).await?;
    Ok(())
}

type ApiError = (StatusCode, String);

fn internal(e: impl std::fmt::Display) -> ApiError {
    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
}

#[derive(Deserialize)]
struct EnrichBody {
    value: String,
}

async fn enrich(
    State(state): State<AppState>,
    Json(body): Json<EnrichBody>,
) -> Result<Json<Vec<Indicator>>, ApiError> {
    let value = body.value.trim();
    if value.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "value is required".to_string()));
    }
    let engine = state.live.read().await.engine.clone();
    let indicators = engine
        .run(Request::Enrich(RawIoc::new(value)))
        .await
        .map_err(internal)?;
    Ok(Json(indicators))
}

#[derive(Deserialize)]
struct CollectQuery {
    entity: String,
    kind: Option<String>,
    limit: Option<usize>,
    tag: Option<String>,
    exclude_tag: Option<String>,
    #[serde(rename = "type")]
    ioc_type: Option<String>,
    min_confidence: Option<u8>,
    since: Option<String>,
    last_days: Option<u32>,
}

async fn collect(
    State(state): State<AppState>,
    Query(q): Query<CollectQuery>,
) -> Result<Json<Vec<Indicator>>, ApiError> {
    if q.entity.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "entity is required".to_string()));
    }
    let request = Request::Collect {
        entity: ThreatEntity::new(
            q.entity,
            crate::parse_kind(q.kind.as_deref().unwrap_or("malware")),
        ),
        filters: Filters {
            max_results: q.limit,
            tag: q.tag,
            exclude_tag: q.exclude_tag,
            ioc_type: q.ioc_type,
            min_confidence: q.min_confidence,
            since: q.since.or_else(|| q.last_days.map(since_days_ago)),
            ..Filters::default()
        },
    };
    let engine = state.live.read().await.engine.clone();
    let indicators = engine.run(request).await.map_err(internal)?;
    Ok(Json(indicators))
}

async fn list_sources(State(state): State<AppState>) -> Json<Vec<SourceInfo>> {
    let sources = state.live.read().await.sources.clone();
    Json((*sources).clone())
}

/// GET `/api/keys` — every known API key's status, masked. Never returns a secret.
async fn list_keys() -> Json<Vec<KeyStatusJson>> {
    Json(key_statuses_json())
}

/// POST `/api/keys` — set a key (written to `.env`) and rebuild the engine so its
/// source activates immediately. Returns the refreshed, masked key list.
async fn set_key(
    State(state): State<AppState>,
    Json(body): Json<SetKeyBody>,
) -> Result<Json<Vec<KeyStatusJson>>, ApiError> {
    let spec = keys::find(&body.source).ok_or((
        StatusCode::BAD_REQUEST,
        format!("unknown source '{}'", body.source),
    ))?;
    keys::set(spec, &body.key, &keys::dotenv_path())
        .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
    // Rebuild so the newly-set key takes effect for subsequent queries.
    {
        let mut live = state.live.write().await;
        *live = build_live(&state.config);
    }
    Ok(Json(key_statuses_json()))
}

#[derive(Deserialize)]
struct SetKeyBody {
    source: String,
    key: String,
}

#[derive(Serialize)]
struct KeyStatusJson {
    slug: String,
    label: String,
    set: bool,
    masked: String,
}

/// The masked key statuses as serializable rows for the dashboard.
fn key_statuses_json() -> Vec<KeyStatusJson> {
    keys::statuses()
        .into_iter()
        .map(|s| KeyStatusJson {
            slug: s.slug.to_string(),
            label: s.label.to_string(),
            set: s.set,
            masked: s.masked,
        })
        .collect()
}

#[derive(Clone, Serialize)]
struct SourceInfo {
    name: String,
    ioc_types: Vec<String>,
    operations: Vec<String>,
}

/// Snapshot the active sources' capabilities for the `/api/sources` endpoint.
fn source_info(active: &[Box<dyn ThreatSource>]) -> Vec<SourceInfo> {
    active
        .iter()
        .map(|s| {
            let caps = s.capabilities();
            SourceInfo {
                name: s.name().to_string(),
                ioc_types: caps
                    .ioc_types
                    .iter()
                    .map(|t| t.as_tag().to_string())
                    .collect(),
                operations: caps
                    .operations
                    .iter()
                    .map(|op| format!("{op:?}").to_lowercase())
                    .collect(),
            }
        })
        .collect()
}
