//! ThreatHarvester CLI — a thin front-end over the `threat_harvester` library crate.

mod tui;
mod web;

use clap::{Parser, Subcommand};
use std::path::Path;
use threat_harvester::attack;
use threat_harvester::config::Config;
use threat_harvester::keys;
use threat_harvester::engine::{
    self, DownloadReport, Engine, FamilyTrend, Outcome, RepackOutcome, SampleRef,
};
use threat_harvester::export::{self, Format};
use threat_harvester::model::entity::{EntityKind, ThreatEntity};
use threat_harvester::model::indicator::{Indicator, IndicatorType};
use threat_harvester::model::request::{since_days_ago, Filters, RawIoc, Request, Sort};
use threat_harvester::sources;

/// The feed look-back window used to rank families for `trending` and for
/// `collect trending`. ThreatFox caps the feed at 7 days; the widest window
/// gives the most stable "what's active" ranking.
const TREND_FEED_DAYS: u32 = 7;

const EXAMPLES: &str = "\
EXAMPLES:
  threatharvester enrich 1.1.1.1                      reputation for one IOC (type auto-detected)
  threatharvester enrich evil[.]com                   defanged input is accepted
  threatharvester trending --last-days 3              families most active now (feed into collect)
  threatharvester collect trending --top 10 --type ipv4 -o csv
                                                      collect C2 IPs across the 10 hottest families
  threatharvester collect trending --type ipv4,ipv6,domain,url --sort recent --head 400 -o csv
                                                      the 400 most-recent C2 network IOCs
  threatharvester collect LockBit -k actor            IOCs for a threat actor
  threatharvester collect Emotet --type sha256        only SHA-256 samples of a family
  threatharvester collect LockBit --last-days 30       only the last 30 days (the latest)
  threatharvester collect LockBit --tag ransomware --download --samples-dir ./out
                                                      collect a group's samples and download them
  threatharvester download <sha256> --dir ./out       fetch one sample by hash
  threatharvester repack --dir ./samples              convert old .gz samples to .zip
  threatharvester keys list                           show which API keys are set (masked)
  threatharvester keys set hybrid-analysis <KEY>       save an API key to .env
  threatharvester sources                             list active sources and what each answers
  threatharvester tui                                 interactive terminal UI (type `help` inside)
  threatharvester serve --port 8080                   local web dashboard on 127.0.0.1

Global: -o json|csv|stix|misp   -c <config.toml>     (RUST_LOG=threat_harvester=debug for detail)";

#[derive(Parser, Debug)]
#[command(name = "threatharvester", version, about, after_help = EXAMPLES)]
struct Cli {
    #[command(subcommand)]
    command: Command,

    /// Output format: json | csv | stix | misp | txt (one value per line)
    #[arg(short, long, default_value = "json", global = true)]
    output: String,

    /// Path to a config file (defaults to $TH_CONFIG or ./threatharvester.toml)
    #[arg(short, long, global = true)]
    config: Option<String>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Enrich a single IOC (IP / domain / URL / hash) — type is auto-detected.
    Enrich {
        /// The IOC value to enrich (may be defanged, e.g. `1[.]2[.]3[.]4`).
        value: String,
    },
    /// Collect IOCs related to a threat entity (actor / malware family / campaign).
    ///
    /// Pass the literal `trending` as the target to skip naming a group and
    /// collect across the top `--top` currently-active families instead.
    Collect {
        /// The entity name to collect for, or `trending` for the active feed.
        target: String,
        /// Entity kind: actor | malware | campaign
        #[arg(short, long, default_value = "malware")]
        kind: String,
        /// With target `trending`: collect across this many top active families.
        #[arg(long, default_value_t = 10)]
        top: usize,
        /// Cap results per source (default: each source's API maximum).
        #[arg(short, long)]
        limit: Option<usize>,
        /// Keep only indicators with a tag containing this text (e.g. ransomware).
        #[arg(long)]
        tag: Option<String>,
        /// Drop indicators with a tag containing this text (e.g. keylogger) —
        /// strips false positives an aggressive actor alias pulls in.
        #[arg(long)]
        exclude_tag: Option<String>,
        /// Keep only indicators of this type, or a comma-separated list of them
        /// (e.g. sha256, or ipv4,ipv6,domain,url for all network IOCs).
        #[arg(long = "type")]
        ioc_type: Option<String>,
        /// Keep only indicators with consensus confidence >= N.
        #[arg(long)]
        min_confidence: Option<u8>,
        /// Keep only indicators seen on/after this date (YYYY-MM-DD).
        #[arg(long)]
        since: Option<String>,
        /// Keep only indicators seen within the last N days (the latest ones).
        #[arg(long = "last-days")]
        last_days: Option<u32>,
        /// Order the final results: `recent` (newest first) or `confidence`.
        #[arg(long)]
        sort: Option<String>,
        /// Keep only the first N entries after sorting — caps the *entries*
        /// returned (unlike --limit, which caps each source query). E.g. the 400
        /// most-recent: `--sort recent --head 400`.
        #[arg(long)]
        head: Option<usize>,
        /// Keep every URL endpoint. By default a collect returns a single URL per
        /// host (scheme://host[:port]); pass this to keep all distinct paths.
        #[arg(long = "all-url-endpoints")]
        all_url_endpoints: bool,
        /// After collecting, download every SHA-256 sample found.
        #[arg(long)]
        download: bool,
        /// With --download, also extract each binary from its zip (password: infected).
        #[arg(long)]
        extract: bool,
        /// Directory for downloaded samples.
        #[arg(long, default_value = "samples")]
        samples_dir: String,
    },
    /// Download malware sample(s) by SHA-256 to disk (MalwareBazaar, then
    /// Hybrid Analysis as a fallback).
    Download {
        /// One or more SHA-256 hashes.
        #[arg(required = true)]
        hashes: Vec<String>,
        /// Directory to save samples into.
        #[arg(short, long, default_value = "samples")]
        dir: String,
        /// Extract the binary from the password-protected zip (password: infected).
        #[arg(long)]
        extract: bool,
    },
    /// Normalize already-downloaded samples: repackage any `.gz`/`.bin` files
    /// under a directory into the uniform password-protected `.zip`.
    Repack {
        /// Directory of samples to normalize (searched recursively).
        #[arg(short, long, default_value = "samples")]
        dir: String,
    },
    /// List the malware families / C2 labels most active across source feeds in
    /// the last few days — starting points for `collect` when you have no names.
    Trending {
        /// Look back this many days (ThreatFox's feed caps the window at 7).
        #[arg(long = "last-days", default_value_t = 3)]
        last_days: u32,
        /// Show at most this many families.
        #[arg(short, long, default_value_t = 25)]
        limit: usize,
        /// Show only families whose name contains this text (case-insensitive).
        #[arg(long)]
        filter: Option<String>,
    },
    /// List the active sources and what each can answer.
    Sources,
    /// View or set API keys (stored in .env).
    Keys {
        #[command(subcommand)]
        action: KeysAction,
    },
    /// Launch the interactive terminal UI.
    Tui,
    /// Serve the local web dashboard + REST API (loopback only).
    Serve {
        /// Port to bind on 127.0.0.1.
        #[arg(short, long, default_value_t = 8080)]
        port: u16,
    },
}

#[derive(Subcommand, Debug)]
enum KeysAction {
    /// List every known API key and whether it is set (values masked).
    List,
    /// Set an API key: `keys set <source> <API_KEY>` (writes to .env).
    Set {
        /// Source slug, e.g. `hybrid-analysis`, `virustotal`, `abuse-ch`.
        source: String,
        /// The API key value.
        key: String,
    },
}

/// What a `collect --download` run needs once the IOCs are in hand: where to put
/// samples, whether to extract them, and the raw entity/tag to classify the
/// destination folder (`<dir>/<family>/YYYY/MM/<category>`). The folder class is
/// resolved *after* the collect — by then ATT&CK has cached its group map, so a
/// name that turned out to be a group is filed under `-Actor/`.
struct DownloadPlan {
    dir: String,
    extract: bool,
    entity_name: String,
    declared_kind: EntityKind,
    tag: Option<String>,
}

/// The `(family, category)` folder labels a collected sample is filed under.
/// `family` is `<name>-<Kind>` (e.g. `Akira-Malware`); `category` is the `--tag`
/// filter, if any (e.g. `ransomware`). Shared by the CLI and TUI so both file
/// downloads the same way.
fn sample_class(entity: &ThreatEntity, tag: Option<&str>) -> (Option<String>, Option<String>) {
    let kind = match entity.kind {
        EntityKind::Actor => "Actor",
        EntityKind::Campaign => "Campaign",
        EntityKind::MalwareFamily => "Malware",
    };
    let family = format!("{}-{kind}", entity.name);
    (Some(family), tag.map(str::to_string))
}

/// A human-readable sketch of where a run's samples will land — e.g.
/// `samples/Akira-Malware/YYYY/MM/ransomware` — for the progress line.
fn describe_dest(dir: &str, family: &Option<String>, category: &Option<String>) -> String {
    let mut s = dir.to_string();
    if let Some(family) = family {
        s.push('/');
        s.push_str(family);
    }
    s.push_str("/YYYY/MM");
    if let Some(category) = category {
        s.push('/');
        s.push_str(category);
    }
    s
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    dotenv::dotenv().ok();
    let cli = Cli::parse();
    // The TUI owns the whole screen, so logs written to stderr would corrupt the
    // display — route them to a file in that mode instead.
    init_logging(matches!(cli.command, Command::Tui));

    let config = match &cli.config {
        Some(path) => Config::from_path(path).unwrap_or_default(),
        None => Config::load(),
    };

    // Commands that don't run an enrich/collect request handle themselves.
    match &cli.command {
        Command::Sources => {
            print_sources(&sources::from_config(&config));
            return Ok(());
        }
        Command::Trending {
            last_days,
            limit,
            filter,
        } => {
            let engine = Engine::new(sources::from_config(&config), config);
            let trends = engine.trends(*last_days).await?;
            print_trends(&trends, filter.as_deref(), *limit, *last_days);
            return Ok(());
        }
        Command::Repack { dir } => {
            repack_dir(Path::new(dir));
            return Ok(());
        }
        Command::Keys { action } => {
            match action {
                KeysAction::List => print_keys(),
                KeysAction::Set { source, key } => match keys::find(source) {
                    Some(spec) => {
                        keys::set(spec, key, &keys::dotenv_path())?;
                        println!("Saved {} → {} in .env", spec.label, spec.env);
                    }
                    None => {
                        let known: Vec<&str> = keys::KEYS.iter().map(|k| k.slug).collect();
                        eprintln!("Unknown source '{source}'. Known: {}", known.join(", "));
                    }
                },
            }
            return Ok(());
        }
        Command::Download {
            hashes,
            dir,
            extract,
        } => {
            let engine = Engine::new(sources::from_config(&config), config);
            // Standalone download has no collect context, so no dates — these
            // land under <dir>/undated/. (collect --download dates them.)
            let items: Vec<SampleRef> = hashes
                .iter()
                .map(|h| SampleRef::new(h.clone(), None))
                .collect();
            let reports = engine.download(&items, Path::new(dir), *extract).await;
            print_download_reports(&reports, false);
            return Ok(());
        }
        Command::Tui => {
            let engine = Engine::new(sources::from_config(&config), config.clone());
            return tui::run(engine, config).await;
        }
        Command::Serve { port } => {
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], *port));
            return web::serve(config, addr).await;
        }
        // `collect trending` needs the feed first, then a multi-family collect —
        // it doesn't map to a single Request, so handle it here and return.
        Command::Collect {
            target,
            top,
            limit,
            tag,
            exclude_tag,
            ioc_type,
            min_confidence,
            since,
            last_days,
            sort,
            head,
            all_url_endpoints,
            download,
            extract,
            samples_dir,
            ..
        } if target.eq_ignore_ascii_case("trending") => {
            let format: Format = cli.output.parse()?;
            let since = since.clone().or_else(|| last_days.map(since_days_ago));
            let filters = Filters {
                max_results: *limit,
                tag: tag.clone(),
                exclude_tag: exclude_tag.clone(),
                ioc_type: ioc_type.clone(),
                min_confidence: *min_confidence,
                since,
                sort: sort.as_deref().map(parse_sort).transpose()?,
                head: *head,
                dedupe_url_hosts: !*all_url_endpoints,
                ..Filters::default()
            };
            let cache_dir = config.cache.dir.clone();
            let engine = Engine::new(sources::from_config(&config), config);

            // Pick the top-N active families from the feed (a 7-day window gives
            // a stable ranking), then collect across all of them at once.
            let trends = engine.trends(TREND_FEED_DAYS).await?;
            let names: Vec<String> = trends.iter().take(*top).map(|t| t.name.clone()).collect();
            if names.is_empty() {
                eprintln!(
                    "No active families from the feed — is ThreatFox enabled and \
                     ABUSE_CH_AUTH_KEY set? (threatharvester keys list)"
                );
                return Ok(());
            }
            eprintln!(
                "Trending: collecting across the top {} active families: {}",
                names.len(),
                names.join(", ")
            );
            let indicators = engine.collect_named(&names, filters).await?;
            println!("{}", export::render(&indicators, format)?);

            if *download {
                let plan = DownloadPlan {
                    dir: samples_dir.clone(),
                    extract: *extract,
                    // No single family — file the mixed set under `Trending-Malware/`.
                    entity_name: "Trending".to_string(),
                    declared_kind: EntityKind::MalwareFamily,
                    tag: tag.clone(),
                };
                download_samples(&engine, &indicators, plan, Path::new(&cache_dir)).await;
            }
            return Ok(());
        }
        _ => {}
    }

    // `download_after` carries a DownloadPlan when `collect --download` is set.
    let (request, download_after) = match &cli.command {
        Command::Enrich { value } => (Request::Enrich(RawIoc::new(value.clone())), None),
        Command::Collect {
            target,
            kind,
            top: _, // only meaningful for the `trending` target, handled above
            limit,
            tag,
            exclude_tag,
            ioc_type,
            min_confidence,
            since,
            last_days,
            sort,
            head,
            all_url_endpoints,
            download,
            extract,
            samples_dir,
        } => {
            let entity = ThreatEntity::new(target.clone(), parse_kind(kind));
            // Relative `--last-days N` becomes a concrete `since` date; an
            // explicit `--since` wins if both are given.
            let since = since.clone().or_else(|| last_days.map(since_days_ago));
            (
                Request::Collect {
                    entity,
                    filters: Filters {
                        max_results: *limit,
                        tag: tag.clone(),
                        exclude_tag: exclude_tag.clone(),
                        ioc_type: ioc_type.clone(),
                        min_confidence: *min_confidence,
                        since,
                        sort: sort.as_deref().map(parse_sort).transpose()?,
                        head: *head,
                        dedupe_url_hosts: !*all_url_endpoints,
                        ..Filters::default()
                    },
                },
                download.then(|| DownloadPlan {
                    dir: samples_dir.clone(),
                    extract: *extract,
                    entity_name: target.clone(),
                    declared_kind: parse_kind(kind),
                    tag: tag.clone(),
                }),
            )
        }
        Command::Sources
        | Command::Trending { .. }
        | Command::Keys { .. }
        | Command::Repack { .. }
        | Command::Download { .. }
        | Command::Tui
        | Command::Serve { .. } => {
            unreachable!("handled above")
        }
    };

    let format: Format = cli.output.parse()?;

    // Kept for post-collect download classification (config is moved into the engine).
    let cache_dir = config.cache.dir.clone();
    let engine = Engine::new(sources::from_config(&config), config);
    let indicators = engine.run(request).await?;

    println!("{}", export::render(&indicators, format)?);

    // Sample downloads report on stderr so stdout stays clean export data.
    if let Some(plan) = download_after {
        download_samples(&engine, &indicators, plan, Path::new(&cache_dir)).await;
    }
    Ok(())
}

/// Download every SHA-256 sample in `indicators` per a [`DownloadPlan`], filing
/// each under `<dir>/<family>/YYYY/MM/<category>/`. Shared by the normal
/// `collect --download` path and the `collect trending --download` path.
async fn download_samples(
    engine: &Engine,
    indicators: &[Indicator],
    plan: DownloadPlan,
    cache_dir: &Path,
) {
    // A name that resolved to an ATT&CK group during the collect is an actor
    // even if collected at the default `malware` kind — file it under `-Actor/`.
    // The map is on disk by now, so this is a cheap sync lookup.
    let kind = if attack::is_known_group(&plan.entity_name, cache_dir) {
        EntityKind::Actor
    } else {
        plan.declared_kind
    };
    let entity = ThreatEntity::new(plan.entity_name.clone(), kind);
    let (family, category) = sample_class(&entity, plan.tag.as_deref());
    // Carry each sample's most-recent sighting date and the resolved
    // classification so it's filed under <dir>/<family>/YYYY/MM/<category>/,
    // where YYYY/MM is when the sample was last seen — matching the recency
    // filter, so a sample kept by --last-days lands in a recent bucket.
    let items: Vec<SampleRef> = indicators
        .iter()
        .filter(|i| i.indicator_type == IndicatorType::Sha256)
        .map(|i| {
            SampleRef::new(i.value.clone(), i.last_seen())
                .with_class(family.clone(), category.clone())
        })
        .collect();
    if items.is_empty() {
        eprintln!("No SHA-256 samples in the results to download.");
    } else {
        eprintln!(
            "Downloading {} sample(s) to {} …",
            items.len(),
            describe_dest(&plan.dir, &family, &category)
        );
        let reports = engine
            .download(&items, Path::new(&plan.dir), plan.extract)
            .await;
        print_download_reports(&reports, true);
    }
}

/// Print one line per requested sample, plus a summary. Routes to stderr when
/// downloads accompany a `collect` (keeping the exported IOCs alone on stdout).
fn print_download_reports(reports: &[DownloadReport], to_stderr: bool) {
    let emit = |s: String| {
        if to_stderr {
            eprintln!("{s}");
        } else {
            println!("{s}");
        }
    };
    let mut saved = 0;
    for r in reports {
        emit(match &r.outcome {
            Outcome::Saved {
                source,
                archive,
                extracted,
                verified,
            } => {
                saved += 1;
                let vtag = if *verified { "verified" } else { "UNVERIFIED" };
                match extracted {
                    Some(p) => format!(
                        "  saved {} -> {} (extracted {}) [{source}, {vtag}]",
                        r.sha256,
                        archive.display(),
                        p.display()
                    ),
                    None => format!(
                        "  saved {} -> {} [{source}, {vtag}]",
                        r.sha256,
                        archive.display()
                    ),
                }
            }
            Outcome::NotFound => format!("  {} not available from any source", r.sha256),
            Outcome::Failed(e) => format!("  {} failed: {e}", r.sha256),
        });
    }
    emit(format!("{saved}/{} sample(s) downloaded", reports.len()));
}

/// Print the ranked active-families table (most IOCs first), optionally filtered
/// by a name substring and capped at `limit` rows. Each name is ready to drop
/// into a `collect` call — the footer shows how.
fn print_trends(trends: &[FamilyTrend], filter: Option<&str>, limit: usize, days: u32) {
    let needle = filter.map(str::to_lowercase);
    let rows: Vec<&FamilyTrend> = trends
        .iter()
        .filter(|t| match &needle {
            Some(n) => t.name.to_lowercase().contains(n),
            None => true,
        })
        .take(limit)
        .collect();

    if rows.is_empty() {
        eprintln!(
            "No active families found in the last {days}d. Check that ThreatFox is \
             enabled and ABUSE_CH_AUTH_KEY is set (`threatharvester keys list`)."
        );
        return;
    }

    println!("Most active families in the last {days}d (feed: ThreatFox):\n");
    println!("{:>6}  {:<30} {:<22} LAST SEEN", "IOCS", "FAMILY", "TYPES");
    for t in &rows {
        let types = t.ioc_types.join(",");
        let last = t.last_seen.as_deref().unwrap_or("-");
        println!("{:>6}  {:<30} {:<22} {last}", t.ioc_count, t.name, types);
    }
    println!(
        "\nFeed any name into a collect, e.g.:\n  \
         threatharvester collect \"{}\" --type ipv4 -o csv",
        rows[0].name
    );
}

/// Print a capability table for the sources that are enabled *and* credentialed
/// (key-gated sources missing their key have already logged a warning and are
/// absent here).
fn print_sources(active: &[Box<dyn sources::ThreatSource>]) {
    println!("{:<15} {:<45} OPERATIONS", "SOURCE", "IOC TYPES");
    for source in active {
        let caps = source.capabilities();
        let types: Vec<&str> = caps.ioc_types.iter().map(|t| t.as_tag()).collect();
        let ops: Vec<&str> = caps
            .operations
            .iter()
            .map(|op| match op {
                sources::Operation::Lookup => "lookup",
                sources::Operation::Search => "search",
                sources::Operation::Feed => "feed",
                sources::Operation::Download => "download",
            })
            .collect();
        println!(
            "{:<15} {:<45} {}",
            source.name(),
            types.join(", "),
            ops.join(", ")
        );
    }
}

/// Print each known API key and whether it's set (value masked), so users can
/// see what's configured without exposing secrets.
fn print_keys() {
    println!("{:<16} {:<40} STATUS", "SOURCE", "ENV VAR");
    for st in keys::statuses() {
        let status = if st.set {
            format!("set ({})", st.masked)
        } else {
            "not set".to_string()
        };
        println!("{:<16} {:<40} {status}", st.slug, st.env);
    }
    println!("\nSet one with:  threatharvester keys set <source> <API_KEY>");
}

/// Recursively repackage every `.gz`/`.bin` sample under `dir` into the uniform
/// password-protected `.zip`, printing one line per conversion plus a summary.
fn repack_dir(dir: &Path) {
    if !dir.exists() {
        eprintln!("No such directory: {}", dir.display());
        return;
    }
    let mut files = Vec::new();
    collect_files(dir, &mut files);

    let (mut converted, mut skipped, mut failed) = (0u32, 0u32, 0u32);
    for path in files {
        match engine::repack_file(&path) {
            RepackOutcome::Converted { archive, verified } => {
                converted += 1;
                let vtag = if verified { "verified" } else { "UNVERIFIED" };
                println!("  {} -> {} [{vtag}]", path.display(), archive.display());
            }
            // Silently pass over files that are already normalized; only surface
            // the ones we couldn't convert.
            RepackOutcome::Skipped(_) => skipped += 1,
            RepackOutcome::Failed(e) => {
                failed += 1;
                eprintln!("  {} failed: {e}", path.display());
            }
        }
    }
    println!("{converted} converted, {skipped} skipped, {failed} failed");
}

/// Collect every file under `dir`, recursing into subdirectories.
fn collect_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("Cannot read {}: {e}", dir.display());
            return;
        }
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, out);
        } else {
            out.push(path);
        }
    }
}

/// Where TUI logs are written (they can't share the terminal with the UI).
const TUI_LOG_PATH: &str = "threatharvester.log";

/// Initialize logging. By default it surfaces warnings from every crate plus our
/// own info-level progress (source classification, caps, download outcomes);
/// `RUST_LOG` overrides — e.g. `RUST_LOG=threat_harvester=debug` for wire-level
/// detail, or `RUST_LOG=error` to quiet it down. In `tui` mode logs are
/// redirected to a file so they never bleed into the full-screen display.
fn init_logging(tui: bool) {
    let mut builder = env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("warn,threat_harvester=info"),
    );
    if tui {
        match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(TUI_LOG_PATH)
        {
            Ok(file) => {
                builder.target(env_logger::Target::Pipe(Box::new(file)));
            }
            // If the log file can't be opened, fall back to silence rather than
            // corrupting the TUI with stderr output.
            Err(_) => {
                builder.filter_level(log::LevelFilter::Off);
            }
        }
    } else {
        builder.format_timestamp(None);
    }
    builder.init();
}

/// Parse the `--sort` value into a [`Sort`] mode; errors on anything else.
fn parse_sort(s: &str) -> anyhow::Result<Sort> {
    match s.to_lowercase().as_str() {
        "recent" | "recency" | "latest" | "newest" => Ok(Sort::Recent),
        "confidence" | "conf" => Ok(Sort::Confidence),
        other => anyhow::bail!("unknown --sort '{other}' (use: recent | confidence)"),
    }
}

fn parse_kind(kind: &str) -> EntityKind {
    match kind.to_lowercase().as_str() {
        "actor" => EntityKind::Actor,
        "campaign" => EntityKind::Campaign,
        _ => EntityKind::MalwareFamily,
    }
}
