//! Interactive terminal UI over the same engine the CLI uses.
//!
//! A single-binary front door: type `enrich <ioc>` or `collect <name>` in the
//! query bar, browse the scored indicators on the left, read full provenance on
//! the right. Queries run on background tasks so the UI never freezes; results
//! arrive over a channel. `e` exports the current set to JSON; `export <fmt>`
//! (json|csv|stix|misp|txt) picks a format; `d` downloads the selected sample.

use crossterm::event::{Event, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use futures::StreamExt;
use ratatui::{prelude::*, widgets::*};
use std::path::Path;
use std::sync::Arc;
use threat_harvester::config::Config;
use threat_harvester::engine::{Engine, FamilyTrend, Outcome, QueryProgress, SampleRef};
use threat_harvester::export::{self, Format};
use threat_harvester::model::entity::{EntityKind, ThreatEntity};
use threat_harvester::model::indicator::{Indicator, IndicatorType};
use threat_harvester::model::request::{since_days_ago, Filters, RawIoc, Request, Sort};
use threat_harvester::{attack, keys, sources};
use tokio::sync::mpsc;

/// Feed look-back window (days) used to rank families for `trending` and
/// `collect trending`. ThreatFox caps its feed at 7 days.
const TREND_FEED_DAYS: u32 = 7;

/// Launch the TUI, borrowing the built engine. `config` is retained so the keys
/// panel can rebuild the engine when a new API key activates a source. Returns
/// when the user quits.
pub async fn run(engine: Engine, config: Config) -> anyhow::Result<()> {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut app = App::new(Arc::new(engine), tx, config);

    let mut terminal = ratatui::init();
    let mut events = EventStream::new();
    let result = loop {
        if let Err(e) = terminal.draw(|f| ui(f, &mut app)) {
            break Err(e.into());
        }
        tokio::select! {
            maybe = events.next() => match maybe {
                Some(Ok(Event::Key(key))) if key.kind == KeyEventKind::Press => {
                    if app.on_key(key) {
                        break Ok(());
                    }
                }
                Some(Err(e)) => break Err(e.into()),
                None => break Ok(()),
                _ => {}
            },
            Some(msg) = rx.recv() => app.apply(msg),
        }
    };
    ratatui::restore();
    result
}

/// A message from a background task back to the UI.
enum Msg {
    Results(Vec<Indicator>),
    Error(String),
    Status(String),
    /// Incremental progress of a `download all` run (one per finished sample).
    Download(DownloadProgress),
    /// Fan-out progress of an in-flight `collect` (one per finished source/family).
    Progress(QueryProgress),
    /// Ranked active families from a `trending` query, for the overlay.
    Trends(Vec<FamilyTrend>),
}

/// Live tally of a `download all` run, streamed as each sample finishes.
#[derive(Clone, Default)]
struct DownloadProgress {
    done: usize,
    total: usize,
    saved: usize,
    verified: usize,
    not_found: usize,
    failed: usize,
}

enum Mode {
    /// Typing a query in the bar.
    Input,
    /// Navigating results.
    Browse,
    /// Editing the interactive filter panel (opened with `f`).
    Filter,
    /// Viewing/editing API keys (opened with `K`).
    Keys,
}

/// Types offered by the filter panel's Type field, each a multi-select toggle.
/// They match [`IndicatorType::as_tag`]; an empty selection means "any type".
/// Exotic types not listed here are still reachable through `filter --type <t>`.
const TYPE_CHOICES: &[&str] = &[
    "sha256", "md5", "sha1", "url", "domain", "ipv4", "ipv6", "btc",
];
/// How many type toggles the Type field holds.
const TYPE_COUNT: usize = TYPE_CHOICES.len();
/// Sort choices cycled on the Sort field: off, recent, confidence.
const SORT_CHOICES: &[&str] = &["off", "recent", "confidence"];
/// Number of focusable fields: Type, Min conf, Tag, Search, Last, Sort, Head, URLs.
const FILTER_FIELDS: usize = 8;
/// Arrow-key step for the Head field (digits type an exact value).
const HEAD_STEP: u32 = 50;

/// Draft state of the interactive filter panel. Held on the [`App`] so a reopen
/// shows the last settings; committed to the visible results by `Enter`. Mirrors
/// every option the `filter` command accepts: multi-type, min-confidence, tag,
/// free-text search, recency (last N days), sort, and head cap.
#[derive(Default)]
struct FilterForm {
    /// Which types are selected (aligned to [`TYPE_CHOICES`]); all-false = any.
    types: [bool; TYPE_COUNT],
    /// The type the ←/→ cursor sits on, toggled in/out with Space.
    type_cursor: usize,
    /// Minimum consensus confidence (0 = no constraint).
    min_conf: u8,
    /// Substring a tag must contain (empty = no constraint).
    tag: String,
    /// Free-text needle matched against value/tags/type (empty = no constraint).
    search: String,
    /// Keep only indicators seen within the last N days (0 = no date filter).
    last_days: u32,
    /// Result order: index into [`SORT_CHOICES`] (0 off, 1 recent, 2 confidence).
    sort_idx: usize,
    /// Keep only the first N after sorting (0 = no cap; inherits the view head).
    head: u32,
    /// Keep every URL endpoint instead of collapsing to one per host (default
    /// false = one URL per host, matching the engine default).
    url_all_endpoints: bool,
    /// Focused field: 0 Type, 1 Min conf, 2 Tag, 3 Search, 4 Last, 5 Sort, 6 Head,
    /// 7 URLs.
    focus: usize,
}

impl FilterForm {
    /// Cycle/nudge the focused field by `delta`: Type moves the toggle cursor,
    /// Sort cycles the order, the numeric fields step; text fields ignore it.
    fn adjust(&mut self, delta: i32) {
        match self.focus {
            0 => {
                let n = TYPE_COUNT as i32;
                self.type_cursor = (((self.type_cursor as i32 + delta) % n + n) % n) as usize;
            }
            1 => self.min_conf = (self.min_conf as i32 + delta * 5).clamp(0, 100) as u8,
            4 => self.last_days = (self.last_days as i64 + delta as i64).clamp(0, 3650) as u32,
            5 => {
                let n = SORT_CHOICES.len() as i32;
                self.sort_idx = (((self.sort_idx as i32 + delta) % n + n) % n) as usize;
            }
            6 => {
                self.head =
                    (self.head as i64 + delta as i64 * HEAD_STEP as i64).clamp(0, 1_000_000) as u32;
            }
            7 => self.url_all_endpoints = !self.url_all_endpoints,
            _ => {}
        }
    }

    /// Route a typed character: Space toggles the cursored Type; digits build
    /// Min conf / Last days / Head; letters extend Tag / Search.
    fn input_char(&mut self, c: char) {
        match self.focus {
            0 if c == ' ' => self.types[self.type_cursor] ^= true,
            1 if c.is_ascii_digit() => {
                let d = (c as u8 - b'0') as u16;
                self.min_conf = (self.min_conf as u16 * 10 + d).min(100) as u8;
            }
            4 if c.is_ascii_digit() => {
                let d = (c as u8 - b'0') as u32;
                self.last_days = (self.last_days * 10 + d).min(3650);
            }
            6 if c.is_ascii_digit() => {
                let d = (c as u8 - b'0') as u32;
                self.head = (self.head.saturating_mul(10) + d).min(1_000_000);
            }
            2 => self.tag.push(c),
            3 => self.search.push(c),
            _ => {}
        }
    }

    /// Delete the last character of the focused field (numeric fields drop a digit).
    fn backspace(&mut self) {
        match self.focus {
            1 => self.min_conf /= 10,
            4 => self.last_days /= 10,
            6 => self.head /= 10,
            2 => {
                self.tag.pop();
            }
            3 => {
                self.search.pop();
            }
            _ => {}
        }
    }

    /// The selected type tags, in panel order (empty = no type constraint).
    fn selected_types(&self) -> Vec<&'static str> {
        TYPE_CHOICES
            .iter()
            .enumerate()
            .filter(|(i, _)| self.types[*i])
            .map(|(_, t)| *t)
            .collect()
    }

    /// Translate the form into the engine's [`Filters`] plus an optional needle,
    /// reusing the same predicate (and now sort/head) the `filter` command uses.
    fn to_filters(&self) -> (Filters, Option<String>) {
        let selected = self.selected_types();
        let sort = match self.sort_idx {
            1 => Some(Sort::Recent),
            2 => Some(Sort::Confidence),
            _ => None,
        };
        let filters = Filters {
            ioc_type: (!selected.is_empty()).then(|| selected.join(",")),
            tag: (!self.tag.is_empty()).then(|| self.tag.clone()),
            min_confidence: (self.min_conf > 0).then_some(self.min_conf),
            since: (self.last_days > 0).then(|| since_days_ago(self.last_days)),
            sort,
            head: (self.head > 0).then_some(self.head as usize),
            dedupe_url_hosts: !self.url_all_endpoints,
            ..Filters::default()
        };
        let needle = (!self.search.is_empty()).then(|| self.search.to_lowercase());
        (filters, needle)
    }

    /// How many of `all` this draft would keep — drives the live count in the
    /// panel title so the effect is visible before committing.
    fn match_count(&self, all: &[Indicator]) -> usize {
        let (filters, needle) = self.to_filters();
        all.iter()
            .filter(|ind| {
                filters.keeps(ind) && needle.as_ref().is_none_or(|n| needle_matches(ind, n))
            })
            .count()
    }
}

struct App {
    engine: Arc<Engine>,
    /// Retained so the keys panel can rebuild the engine after a key changes.
    config: Config,
    tx: mpsc::UnboundedSender<Msg>,
    mode: Mode,
    input: String,
    status: String,
    /// The currently displayed indicators (possibly a filtered subset).
    indicators: Vec<Indicator>,
    /// The full, unfiltered result set from the last query — `filter` narrows
    /// this into `indicators` without hitting the network again.
    all_indicators: Vec<Indicator>,
    list: ListState,
    samples_dir: String,
    /// `(family, category)` labels from the last collect, used to file downloads
    /// the same way the CLI does (`<dir>/<family>/YYYY/MM/<category>`). Both are
    /// `None` after an enrich or before any collect.
    class: (Option<String>, Option<String>),
    /// The `(entity, tag)` of an in-flight collect, held until its results land
    /// so the download folder can be classified once the ATT&CK group map is
    /// cached (a group name then files under `-Actor/`). `None` for enrich.
    pending_class: Option<(ThreatEntity, Option<String>)>,
    /// When set, the help overlay (commands + keys) is drawn over the results.
    show_help: bool,
    /// Set when the pending query already ordered its results (a `--sort` was
    /// given), so `apply` keeps the engine's order instead of its default
    /// confidence sort. Consumed when the results land.
    results_presorted: bool,
    /// A `--head N` from a collect is a *view* cap in the TUI (not a hard cut):
    /// the full pulled set is kept in `all_indicators` so filters span all of
    /// it, and only the shown list is capped to N. `None` = show everything.
    view_head: Option<usize>,
    /// Ranked active families from the last `trending` query.
    trends: Vec<FamilyTrend>,
    /// When set, the trending overlay is drawn over the results.
    show_trending: bool,
    /// Draft state of the filter panel, shown while in [`Mode::Filter`].
    filter_form: FilterForm,
    /// Which key row is selected in the keys panel ([`Mode::Keys`]).
    keys_sel: usize,
    /// The value being typed for the selected key row (masked in the display).
    keys_input: String,
    /// Progress of the current/last `download all`, shown as a bar. `None` until
    /// the first `D`, cleared when a new query loads.
    download: Option<DownloadProgress>,
    /// Fan-out progress of an in-flight `collect`, shown as a bar while the query
    /// runs. `Some` from submit until the results (or an error) land.
    query_progress: Option<QueryProgress>,
    /// Format for the per-type value lists `D` writes next to the samples
    /// (a hashlist, plus one file per network type). Defaults to plain text
    /// (one value per line); set with `bundle <fmt>`.
    bundle_format: Format,
    /// Every non-empty command submitted this session, oldest first — recalled
    /// in the query bar with ↑/↓ (like a shell history).
    history: Vec<String>,
    /// Cursor into `history` while browsing it with ↑/↓; `None` means the live,
    /// editable line (not recalling anything).
    history_pos: Option<usize>,
    /// The in-progress text stashed when history browsing starts, so ↓ past the
    /// newest entry restores whatever was being typed.
    history_draft: String,
}

impl App {
    fn new(engine: Arc<Engine>, tx: mpsc::UnboundedSender<Msg>, config: Config) -> Self {
        Self {
            engine,
            config,
            tx,
            mode: Mode::Input,
            input: String::new(),
            status: "type a query — e.g. `enrich 1.1.1.1`, `collect LockBit`, or `help`"
                .to_string(),
            indicators: Vec::new(),
            all_indicators: Vec::new(),
            list: ListState::default(),
            samples_dir: "samples".to_string(),
            class: (None, None),
            pending_class: None,
            show_help: false,
            results_presorted: false,
            view_head: None,
            trends: Vec::new(),
            show_trending: false,
            filter_form: FilterForm::default(),
            keys_sel: 0,
            keys_input: String::new(),
            download: None,
            query_progress: None,
            bundle_format: Format::Text,
            history: Vec::new(),
            history_pos: None,
            history_draft: String::new(),
        }
    }

    fn selected(&self) -> Option<&Indicator> {
        self.list.selected().and_then(|i| self.indicators.get(i))
    }

    /// Returns `true` when the app should quit.
    fn on_key(&mut self, key: KeyEvent) -> bool {
        // Ctrl-C always quits.
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            return true;
        }
        match self.mode {
            Mode::Input => match key.code {
                KeyCode::Enter => self.submit(),
                KeyCode::Esc => self.mode = Mode::Browse,
                KeyCode::Up => self.history_prev(),
                KeyCode::Down => self.history_next(),
                KeyCode::Backspace => {
                    // Editing detaches from history: the line becomes the live one.
                    self.history_pos = None;
                    self.input.pop();
                }
                KeyCode::Char(c) => {
                    self.history_pos = None;
                    self.input.push(c);
                }
                _ => {}
            },
            Mode::Browse => match key.code {
                KeyCode::Char('q') => return true,
                KeyCode::Char('i') | KeyCode::Char('/') => {
                    self.show_help = false;
                    self.show_trending = false;
                    self.mode = Mode::Input;
                }
                KeyCode::Char('f') => {
                    self.show_help = false;
                    self.show_trending = false;
                    self.mode = Mode::Filter;
                }
                KeyCode::Char('K') => {
                    self.show_help = false;
                    self.show_trending = false;
                    self.keys_input.clear();
                    self.mode = Mode::Keys;
                }
                KeyCode::Char('j') | KeyCode::Down => self.step(1),
                KeyCode::Char('k') | KeyCode::Up => self.step(-1),
                KeyCode::Char('e') => self.export(),
                KeyCode::Char('d') => self.download_selected(),
                KeyCode::Char('D') => self.download_all(),
                KeyCode::Char('?') | KeyCode::Char('h') => {
                    self.show_trending = false;
                    self.show_help = !self.show_help;
                }
                KeyCode::Esc => {
                    self.show_help = false;
                    self.show_trending = false;
                }
                _ => {}
            },
            // The filter panel: move between fields, edit the focused one, then
            // Enter to apply to the results or Esc to back out unchanged.
            Mode::Filter => match key.code {
                KeyCode::Esc => self.mode = Mode::Browse,
                KeyCode::Enter => {
                    self.apply_form();
                    self.mode = Mode::Browse;
                }
                KeyCode::Tab | KeyCode::Down => {
                    self.filter_form.focus = (self.filter_form.focus + 1) % FILTER_FIELDS;
                }
                KeyCode::BackTab | KeyCode::Up => {
                    self.filter_form.focus =
                        (self.filter_form.focus + FILTER_FIELDS - 1) % FILTER_FIELDS;
                }
                KeyCode::Left => self.filter_form.adjust(-1),
                KeyCode::Right => self.filter_form.adjust(1),
                KeyCode::Backspace => self.filter_form.backspace(),
                KeyCode::Char(c) => self.filter_form.input_char(c),
                _ => {}
            },
            // The keys panel: pick a source row, type its key, Enter to save.
            Mode::Keys => match key.code {
                KeyCode::Esc => self.mode = Mode::Browse,
                KeyCode::Enter => self.save_key(),
                KeyCode::Tab | KeyCode::Down => {
                    self.keys_sel = (self.keys_sel + 1) % keys::KEYS.len();
                    self.keys_input.clear();
                }
                KeyCode::BackTab | KeyCode::Up => {
                    self.keys_sel = (self.keys_sel + keys::KEYS.len() - 1) % keys::KEYS.len();
                    self.keys_input.clear();
                }
                KeyCode::Backspace => {
                    self.keys_input.pop();
                }
                KeyCode::Char(c) => self.keys_input.push(c),
                _ => {}
            },
        }
        false
    }

    fn step(&mut self, delta: isize) {
        if self.indicators.is_empty() {
            return;
        }
        let last = self.indicators.len() - 1;
        let cur = self.list.selected().unwrap_or(0) as isize;
        let next = (cur + delta).clamp(0, last as isize) as usize;
        self.list.select(Some(next));
    }

    fn submit(&mut self) {
        let query = self.input.trim().to_string();
        self.mode = Mode::Browse;
        if query.is_empty() {
            return;
        }
        // Record in session history (skip a straight repeat of the last command)
        // and clear the bar + reset the ↑/↓ cursor so the next recall starts fresh.
        if self.history.last() != Some(&query) {
            self.history.push(query.clone());
        }
        self.history_pos = None;
        self.history_draft.clear();
        self.input.clear();
        if is_help(&query) {
            self.show_help = true;
            self.input.clear();
            self.status = "commands & keys — press ? or Esc to close".to_string();
            return;
        }
        let first = query.split_whitespace().next().unwrap_or("");
        // `filter …` narrows the current results locally; `dir <path>` sets the
        // download target. Neither hits the network.
        if first.eq_ignore_ascii_case("filter") {
            self.apply_filter(&query);
            self.input.clear();
            return;
        }
        // `exclude …` is `filter`'s inverse: it drops the matching rows from the
        // *current* view, so it stacks on a prior `filter` (narrow, then subtract).
        if first.eq_ignore_ascii_case("exclude") {
            self.apply_exclude(&query);
            self.input.clear();
            return;
        }
        if first.eq_ignore_ascii_case("dir") {
            let path = query[first.len()..].trim();
            if path.is_empty() {
                self.status = format!(
                    "samples dir: {}  (type `dir <path>` to change)",
                    self.samples_dir
                );
            } else {
                self.samples_dir = path.to_string();
                self.status = format!("samples dir set to {path}");
            }
            self.input.clear();
            return;
        }
        // `export [format] [path]` writes the current view to disk. Format is
        // json (default) | csv | stix | misp | txt; txt is one value per line.
        // A trailing token that isn't a known format is taken as the path.
        if first.eq_ignore_ascii_case("export") {
            self.run_export(&query);
            self.input.clear();
            return;
        }
        // `bundle [format]` sets the format for the per-type value lists that `D`
        // writes next to the samples (default txt). No arg reports the current one.
        if first.eq_ignore_ascii_case("bundle") {
            self.set_bundle_format(&query);
            self.input.clear();
            return;
        }
        // `trending [--last-days N]` pulls the recent-IOC feed and shows the most
        // active families in an overlay — start here when you have no names yet.
        if first.eq_ignore_ascii_case("trending") {
            self.launch_trending(&query);
            self.input.clear();
            return;
        }
        // `collect trending [--top N]` skips naming a group and collects across
        // the top-N active families at once, landing in the normal results view.
        if first.eq_ignore_ascii_case("collect") {
            let second = query.split_whitespace().nth(1).unwrap_or("");
            if second.eq_ignore_ascii_case("trending") {
                self.launch_collect_trending(&query);
                self.input.clear();
                return;
            }
        }
        self.show_help = false;
        self.show_trending = false;
        let request = match parse_query(&query) {
            Ok(r) => r,
            Err(e) => {
                self.status = format!("parse error: {e}");
                return;
            }
        };
        // Defer download classification until the results land: the collect
        // caches the ATT&CK group map, so a group name can then be filed under
        // `-Actor/`. Stash the entity/tag now; an enrich clears any prior class.
        self.pending_class = match &request {
            Request::Collect { entity, filters } => Some((entity.clone(), filters.tag.clone())),
            _ => None,
        };
        if self.pending_class.is_none() {
            self.class = (None, None);
        }
        // A plain `collect`/`enrich` from the bar carries no `--sort`/`--head`,
        // so order by confidence and show the whole set.
        self.results_presorted = false;
        self.view_head = None;
        // A collect fans out across many sources/families and can take a while, so
        // drive a live gauge from its progress ticks; an enrich is a quick handful
        // of lookups and needs none.
        let with_progress = matches!(request, Request::Collect { .. });
        self.download = None; // a new query supersedes any lingering download bar
        self.query_progress = with_progress.then(QueryProgress::default);
        self.status = format!("querying: {query} …");
        let engine = self.engine.clone();
        let tx = self.tx.clone();
        tokio::spawn(async move {
            let result = if with_progress {
                let ptx = tx.clone();
                let report = move |p| {
                    let _ = ptx.send(Msg::Progress(p));
                };
                engine.run_with_progress(request, Some(&report)).await
            } else {
                engine.run(request).await
            };
            let msg = match result {
                Ok(inds) => Msg::Results(inds),
                Err(e) => Msg::Error(format!("{e:#}")),
            };
            let _ = tx.send(msg);
        });
    }

    /// ↑ in the query bar: step back to an older command. The first press stashes
    /// whatever is being typed (restored by stepping past the newest again).
    fn history_prev(&mut self) {
        if self.history.is_empty() {
            return;
        }
        let pos = match self.history_pos {
            None => {
                self.history_draft = self.input.clone();
                self.history.len() - 1
            }
            Some(0) => 0, // already at the oldest — stay put
            Some(p) => p - 1,
        };
        self.history_pos = Some(pos);
        self.input = self.history[pos].clone();
    }

    /// ↓ in the query bar: step toward newer commands, then back to the live line
    /// (restoring the stashed draft) once past the newest entry.
    fn history_next(&mut self) {
        let Some(pos) = self.history_pos else {
            return; // already on the live line
        };
        if pos + 1 < self.history.len() {
            self.history_pos = Some(pos + 1);
            self.input = self.history[pos + 1].clone();
        } else {
            // Stepped past the newest: back to the (possibly edited) live line.
            self.history_pos = None;
            self.input = std::mem::take(&mut self.history_draft);
        }
    }

    /// Kick off a `trending [--last-days N]` query on a background task. Ranked
    /// families arrive as [`Msg::Trends`] and open the trending overlay.
    fn launch_trending(&mut self, query: &str) {
        let parts: Vec<&str> = query.split_whitespace().collect();
        // parts[0] is the "trending" verb; the only option is `--last-days N`.
        let mut days = 3u32;
        let mut i = 1;
        while i < parts.len() {
            match parts[i] {
                "--last-days" => match parts.get(i + 1).and_then(|s| s.parse().ok()) {
                    Some(n) => {
                        days = n;
                        i += 2;
                    }
                    None => {
                        self.status = "`--last-days` needs a number".to_string();
                        return;
                    }
                },
                other => {
                    self.status = format!("unknown option `{other}` (try `trending --last-days 3`)");
                    return;
                }
            }
        }
        self.show_help = false;
        self.status = format!("loading active families (last {days}d) …");
        let engine = self.engine.clone();
        let tx = self.tx.clone();
        tokio::spawn(async move {
            let msg = match engine.trends(days).await {
                Ok(t) => Msg::Trends(t),
                Err(e) => Msg::Error(format!("{e:#}")),
            };
            let _ = tx.send(msg);
        });
    }

    /// Kick off `collect trending [--top N] [filters]`: fetch the feed, take the
    /// top-N active families, and collect across all of them. Results land in
    /// the normal indicator view (as any collect would). Shares the collect
    /// filter grammar (`--type/--tag/--min-confidence/--since/--last-days/--limit`).
    fn launch_collect_trending(&mut self, query: &str) {
        let parts: Vec<&str> = query.split_whitespace().collect();
        // parts[0] = "collect", parts[1] = "trending"; options follow.
        let mut top = 10usize;
        let mut filters = Filters::default();
        let mut i = 2;
        while i < parts.len() {
            let flag = parts[i];
            let val = parts.get(i + 1).copied();
            // Options that take a value share this "missing value" error path.
            let missing = |field: &str| format!("`{field}` needs a value");
            match flag {
                "--top" => match val.and_then(|s| s.parse::<usize>().ok()) {
                    Some(n) => top = n,
                    None => return self.status = "`--top` needs a number".to_string(),
                },
                "--limit" | "-l" => match val.and_then(|s| s.parse::<usize>().ok()) {
                    Some(n) => filters.max_results = Some(n),
                    None => return self.status = "`--limit` needs a number".to_string(),
                },
                "--min-confidence" | "-m" => match val.and_then(|s| s.parse::<u8>().ok()) {
                    Some(n) => filters.min_confidence = Some(n),
                    None => return self.status = "`--min-confidence` must be 0-100".to_string(),
                },
                "--last-days" => match val.and_then(|s| s.parse::<u32>().ok()) {
                    Some(n) => filters.since = Some(since_days_ago(n)),
                    None => return self.status = "`--last-days` needs a number".to_string(),
                },
                "--head" => match val.and_then(|s| s.parse::<usize>().ok()) {
                    Some(n) => filters.head = Some(n),
                    None => return self.status = "`--head` needs a number".to_string(),
                },
                "--sort" => match val.map(parse_sort) {
                    Some(Some(s)) => filters.sort = Some(s),
                    Some(None) => {
                        return self.status = "`--sort` must be recent|confidence".to_string()
                    }
                    None => return self.status = missing("--sort"),
                },
                "--type" => match val {
                    Some(v) => filters.ioc_type = Some(v.to_string()),
                    None => return self.status = missing("--type"),
                },
                "--tag" => match val {
                    Some(v) => filters.tag = Some(v.to_string()),
                    None => return self.status = missing("--tag"),
                },
                "--since" => match val {
                    Some(v) => filters.since = Some(v.to_string()),
                    None => return self.status = "`--since` needs a YYYY-MM-DD date".to_string(),
                },
                // Valueless flag: keep every URL endpoint (default collapses to one
                // per host). Advance by one and skip the shared two-token step.
                "--all-url-endpoints" | "--all-endpoints" => {
                    filters.dedupe_url_hosts = false;
                    i += 1;
                    continue;
                }
                other => {
                    self.status = format!("unknown option `{other}` (try `--top`, `--type`)");
                    return;
                }
            }
            i += 2;
        }
        // A trending collect has no single entity, so no download classification.
        self.show_help = false;
        self.show_trending = false;
        self.pending_class = None;
        self.class = (None, None);
        // If the user asked for an order, keep the engine's — don't let `apply`
        // re-sort by confidence over it.
        self.results_presorted = filters.sort.is_some();
        // `--head` is a *view* cap here: take it off the engine filters (so the
        // engine returns the full pulled, sorted set for filtering) and hold it
        // as the shown-row cap instead.
        self.view_head = filters.head.take();
        self.download = None; // a new query supersedes any lingering download bar
        self.query_progress = Some(QueryProgress::default());
        self.status = format!("collecting across the top {top} active families …");
        let engine = self.engine.clone();
        let tx = self.tx.clone();
        tokio::spawn(async move {
            let msg = match engine.trends(TREND_FEED_DAYS).await {
                Ok(trends) => {
                    let names: Vec<String> =
                        trends.into_iter().take(top).map(|t| t.name).collect();
                    if names.is_empty() {
                        Msg::Error(
                            "no active families from the feed — is ThreatFox on? \
                             (K to add ABUSE_CH_AUTH_KEY)"
                                .to_string(),
                        )
                    } else {
                        let ptx = tx.clone();
                        let report = move |p| {
                            let _ = ptx.send(Msg::Progress(p));
                        };
                        match engine
                            .collect_named_with_progress(&names, filters, Some(&report))
                            .await
                        {
                            Ok(inds) => Msg::Results(inds),
                            Err(e) => Msg::Error(format!("{e:#}")),
                        }
                    }
                }
                Err(e) => Msg::Error(format!("{e:#}")),
            };
            let _ = tx.send(msg);
        });
    }

    /// Quick export bound to the `e` key: the current view as JSON, to the
    /// default path. Same as typing `export json`.
    fn export(&mut self) {
        self.export_as(Format::Json, None);
    }

    /// Parse an `export [format] [path]` command and run it. Both tokens are
    /// optional and order-tolerant: a token that parses as a format sets the
    /// format, anything else is treated as the output path. Defaults to JSON at
    /// the format's conventional file name.
    fn run_export(&mut self, query: &str) {
        let mut format = Format::Json;
        let mut path: Option<String> = None;
        for tok in query.split_whitespace().skip(1) {
            match tok.parse::<Format>() {
                Ok(f) => format = f,
                Err(_) => path = Some(tok.to_string()),
            }
        }
        self.export_as(format, path.as_deref());
    }

    /// `bundle [format]` — set (or report) the format `D` uses for the per-type
    /// value lists it writes beside the samples. Default is txt.
    fn set_bundle_format(&mut self, query: &str) {
        match query.split_whitespace().nth(1) {
            None => {
                self.status = format!(
                    "bundle format: {} — `bundle json|csv|txt|stix|misp` to change",
                    self.bundle_format.ext()
                );
            }
            Some(tok) => match tok.parse::<Format>() {
                Ok(f) => {
                    self.bundle_format = f;
                    self.status =
                        format!("bundle format set to {} (D writes .{})", f.ext(), f.ext());
                }
                Err(e) => self.status = format!("{e}"),
            },
        }
    }

    /// Write the current view in `format` to `path` (or the format's default
    /// file name). Exports exactly what's on screen — filter/exclude first to
    /// shape the file. `Format::Text` yields one IOC value per line.
    fn export_as(&mut self, format: Format, path: Option<&str>) {
        if self.indicators.is_empty() {
            self.status = "nothing to export".to_string();
            return;
        }
        let path = path
            .map(str::to_string)
            .unwrap_or_else(|| format!("th-export.{}", format.ext()));
        self.status = match export::render(&self.indicators, format)
            .map_err(|e| e.to_string())
            .and_then(|s| std::fs::write(&path, s).map_err(|e| e.to_string()))
        {
            Ok(()) => format!("exported {} indicator(s) to {path}", self.indicators.len()),
            Err(e) => format!("export failed: {e}"),
        };
    }

    fn download_selected(&mut self) {
        let Some(ind) = self.selected() else {
            self.status = "nothing selected".to_string();
            return;
        };
        if ind.indicator_type != IndicatorType::Sha256 {
            self.status = "select a SHA-256 indicator to download".to_string();
            return;
        }
        let hash = ind.value.clone();
        // File by the most-recent sighting so it matches the recency filter.
        let date = ind.last_seen();
        let dir = self.samples_dir.clone();
        let class = self.class.clone();
        let engine = self.engine.clone();
        let tx = self.tx.clone();
        self.status = format!("downloading {}… ", &hash[..16.min(hash.len())]);
        tokio::spawn(async move {
            let items = vec![SampleRef::new(hash, date).with_class(class.0, class.1)];
            let reports = engine.download(&items, Path::new(&dir), false).await;
            let text = match reports.into_iter().next().map(|r| r.outcome) {
                Some(Outcome::Saved {
                    archive, verified, ..
                }) => format!(
                    "saved {} [{}]",
                    archive.display(),
                    if verified { "verified" } else { "UNVERIFIED" }
                ),
                Some(Outcome::NotFound) => "sample not available from any source".to_string(),
                Some(Outcome::Failed(e)) => format!("download failed: {e}"),
                None => "no download result".to_string(),
            };
            let _ = tx.send(Msg::Status(text));
        });
    }

    /// `D`: dump the whole current view to disk. Two things land in the samples
    /// dir side by side:
    ///   1. a value list per IOC type (a hashlist next to the samples, plus
    ///      domain / ipv4 / ipv6 / url / … files), so every rendered value is
    ///      saved, grouped by type — see [`write_type_lists`];
    ///   2. the raw SHA-256 samples themselves, filed under `YYYY/MM`, exactly
    ///      as before.
    fn download_all(&mut self) {
        if self.indicators.is_empty() {
            self.status = "nothing to download — run a query first".to_string();
            return;
        }
        let dir = self.samples_dir.clone();
        // 1) Write the per-type value lists next to where the samples will land.
        let bundle_note = match self.write_type_lists(Path::new(&dir)) {
            Ok(files) if !files.is_empty() => {
                let parts: Vec<String> =
                    files.iter().map(|(name, n)| format!("{name} ({n})")).collect();
                format!("wrote {}", parts.join(", "))
            }
            Ok(_) => "no lists to write".to_string(),
            Err(e) => format!("list write failed: {e}"),
        };

        // 2) Kick off the SHA-256 sample downloads (streamed progress).
        let items: Vec<SampleRef> = self
            .indicators
            .iter()
            .filter(|i| i.indicator_type == IndicatorType::Sha256)
            .map(|i| {
                SampleRef::new(i.value.clone(), i.last_seen())
                    .with_class(self.class.0.clone(), self.class.1.clone())
            })
            .collect();
        if items.is_empty() {
            // Nothing to fetch as a binary, but the lists (e.g. the IP/domain
            // blocklists) were still written — report that and stop.
            self.status = format!("{bundle_note} → {dir}/ · no SHA-256 samples to download");
            return;
        }
        let total = items.len();
        let engine = self.engine.clone();
        let tx = self.tx.clone();
        self.download = Some(DownloadProgress {
            total,
            ..Default::default()
        });
        let layout = match &self.class.0 {
            Some(family) => format!("{dir}/{family}/YYYY/MM"),
            None => format!("{dir}/ (by YYYY/MM)"),
        };
        self.status = format!("{bundle_note} · downloading 0/{total} samples to {layout} …");
        // Download one at a time so we can report progress after each sample.
        tokio::spawn(async move {
            let mut prog = DownloadProgress {
                total,
                ..Default::default()
            };
            for item in items {
                let reports = engine.download(&[item], Path::new(&dir), false).await;
                for r in &reports {
                    match &r.outcome {
                        Outcome::Saved { verified, .. } => {
                            prog.saved += 1;
                            if *verified {
                                prog.verified += 1;
                            }
                        }
                        Outcome::NotFound => prog.not_found += 1,
                        Outcome::Failed(_) => prog.failed += 1,
                    }
                }
                prog.done += reports.len();
                let _ = tx.send(Msg::Download(prog.clone()));
            }
        });
    }

    /// Write the current view's values into `dir`, one file per IOC type, in the
    /// bundle format (default: txt, one value per line). Returns `(filename,
    /// count)` for each type written, sorted by type. The `sha256.<ext>` file is
    /// the hashlist that sits next to the downloaded samples; `ipv4`, `ipv6`,
    /// `domain`, `url`, … each get their own file so a blocklist import can pick
    /// exactly the type it wants. View order (e.g. a recency sort) is preserved.
    fn write_type_lists(&self, dir: &Path) -> std::io::Result<Vec<(String, usize)>> {
        use std::collections::BTreeMap;
        let mut by_type: BTreeMap<&str, Vec<Indicator>> = BTreeMap::new();
        for ind in &self.indicators {
            by_type
                .entry(ind.indicator_type.as_tag())
                .or_default()
                .push(ind.clone());
        }
        if by_type.is_empty() {
            return Ok(Vec::new());
        }
        std::fs::create_dir_all(dir)?;
        let ext = self.bundle_format.ext();
        let mut written = Vec::new();
        for (tag, inds) in by_type {
            let body = export::render(&inds, self.bundle_format)
                .map_err(|e| std::io::Error::other(e.to_string()))?;
            let name = format!("{tag}.{ext}");
            std::fs::write(dir.join(&name), body)?;
            written.push((name, inds.len()));
        }
        Ok(written)
    }

    /// Narrow the full result set into the displayed view using a `filter …`
    /// line. `filter clear` (or `reset`/`off`) restores everything.
    fn apply_filter(&mut self, query: &str) {
        if self.all_indicators.is_empty() {
            self.status = "nothing to filter — run a query first".to_string();
            return;
        }
        let parts: Vec<&str> = query.split_whitespace().collect();
        // parts[0] is the "filter" verb itself.
        if matches!(
            parts.get(1).map(|s| s.to_ascii_lowercase()).as_deref(),
            Some("clear") | Some("reset") | Some("off")
        ) {
            // Restore the full set, still honoring the collect's view head.
            self.indicators = self.cap_to_view(self.all_indicators.clone());
            self.reselect();
            self.status = format!(
                "filter cleared — {} of {} shown",
                self.indicators.len(),
                self.all_indicators.len()
            );
            return;
        }
        let (mut filters, needle) = match parse_filter(&parts[1..]) {
            Ok(spec) => spec,
            Err(e) => {
                self.status = format!("filter error: {e}");
                return;
            }
        };
        // A `filter` line with no explicit `--head` inherits the collect's view
        // cap, so the shown count stays bounded while the filter still runs
        // across the whole pulled set.
        if filters.head.is_none() {
            filters.head = self.view_head;
        }
        let needle = needle.map(|n| n.to_lowercase());
        let mut filtered: Vec<Indicator> = self
            .all_indicators
            .iter()
            .filter(|ind| {
                filters.keeps(ind) && needle.as_ref().is_none_or(|n| needle_matches(ind, n))
            })
            .cloned()
            .collect();
        // Apply any `--sort` / `--head` (or the inherited view cap) to the set.
        filters.finalize(&mut filtered);
        let n = filtered.len();
        self.indicators = filtered;
        self.reselect();
        self.status = format!(
            "filtered to {n} of {} — `filter clear` to reset · D to download all",
            self.all_indicators.len()
        );
    }

    /// Drop the rows matching an `exclude …` line from the *current* view — the
    /// inverse of [`apply_filter`], sharing its option grammar (`--tag`, `--type`,
    /// `--min-confidence`, or a bare needle). Subtracting from the displayed set
    /// (not the full one) lets it stack on a prior `filter`. `exclude clear`
    /// restores the full result set, like `filter clear`.
    fn apply_exclude(&mut self, query: &str) {
        if self.all_indicators.is_empty() {
            self.status = "nothing to exclude — run a query first".to_string();
            return;
        }
        let parts: Vec<&str> = query.split_whitespace().collect();
        if matches!(
            parts.get(1).map(|s| s.to_ascii_lowercase()).as_deref(),
            Some("clear") | Some("reset") | Some("off")
        ) {
            self.indicators = self.cap_to_view(self.all_indicators.clone());
            self.reselect();
            self.status = format!(
                "exclude cleared — {} of {} shown",
                self.indicators.len(),
                self.all_indicators.len()
            );
            return;
        }
        let (filters, needle) = match parse_filter(&parts[1..]) {
            Ok(spec) => spec,
            Err(e) => {
                self.status = format!("exclude error: {e}");
                return;
            }
        };
        let needle = needle.map(|n| n.to_lowercase());
        let before = self.indicators.len();
        // Keep a row unless it matches the exclude spec — the negation of the
        // predicate `apply_filter` keeps by.
        self.indicators.retain(|ind| {
            !(filters.keeps(ind) && needle.as_ref().is_none_or(|n| needle_matches(ind, n)))
        });
        // Count the exclusions before any `--head` cap so the tally reflects only
        // what `exclude` dropped, then honor `--sort` / `--head` on what remains.
        let removed = before - self.indicators.len();
        let mut kept = std::mem::take(&mut self.indicators);
        filters.finalize(&mut kept);
        self.indicators = kept;
        self.reselect();
        self.status = format!(
            "excluded {removed} — {} of {} shown · `exclude clear` to reset · D to download all",
            self.indicators.len(),
            self.all_indicators.len()
        );
    }

    /// Commit the filter panel's draft to the visible results, narrowing the
    /// full set the same way the `filter` command does. An all-default form
    /// keeps everything (i.e. acts as a clear).
    fn apply_form(&mut self) {
        if self.all_indicators.is_empty() {
            self.status = "nothing to filter — run a query first".to_string();
            return;
        }
        let (mut filters, needle) = self.filter_form.to_filters();
        // If the panel's Head field is left at 0, inherit the collect's view cap;
        // an explicit Head overrides it.
        if filters.head.is_none() {
            filters.head = self.view_head;
        }
        let mut filtered: Vec<Indicator> = self
            .all_indicators
            .iter()
            .filter(|ind| {
                filters.keeps(ind) && needle.as_ref().is_none_or(|n| needle_matches(ind, n))
            })
            .cloned()
            .collect();
        filters.finalize(&mut filtered);
        let n = filtered.len();
        self.indicators = filtered;
        self.reselect();
        self.status = format!(
            "filtered to {n} of {} — `f` to adjust · D download all",
            self.all_indicators.len()
        );
    }

    /// Save the typed key for the selected source to `.env`, then rebuild the
    /// engine so the source activates immediately (no restart). Empty input is a
    /// no-op with a hint.
    fn save_key(&mut self) {
        let value = self.keys_input.trim().to_string();
        if value.is_empty() {
            self.status = "type a key value first".to_string();
            return;
        }
        let Some(spec) = keys::KEYS.get(self.keys_sel) else {
            return;
        };
        match keys::set(spec, &value, &keys::dotenv_path()) {
            Ok(()) => {
                // Rebuild sources from config now the env var is set, so the new
                // key takes effect for the next query. Old Arc clones held by
                // in-flight tasks finish against the previous engine.
                self.engine = Arc::new(Engine::new(
                    sources::from_config(&self.config),
                    self.config.clone(),
                ));
                self.keys_input.clear();
                self.status = format!("saved {} — source active now", spec.label);
            }
            Err(e) => self.status = format!("save failed: {e}"),
        }
    }

    /// Cap a list to the current view head (a collect's `--head`), if any.
    fn cap_to_view(&self, mut v: Vec<Indicator>) -> Vec<Indicator> {
        if let Some(h) = self.view_head {
            v.truncate(h);
        }
        v
    }

    /// Reset the list selection to the first row (or nothing when empty).
    fn reselect(&mut self) {
        self.list.select((!self.indicators.is_empty()).then_some(0));
    }

    fn apply(&mut self, msg: Msg) {
        match msg {
            Msg::Results(mut inds) => {
                // Classify the download folder now the ATT&CK map is cached: a
                // name that resolved to a group files under `-Actor/`.
                if let Some((entity, tag)) = self.pending_class.take() {
                    let kind = if attack::is_known_group(&entity.name, self.engine.cache_dir()) {
                        EntityKind::Actor
                    } else {
                        entity.kind
                    };
                    let classed = ThreatEntity::new(entity.name, kind);
                    self.class = crate::sample_class(&classed, tag.as_deref());
                }
                // Default view order is highest-confidence first; but when the
                // query already ordered its results (a `--sort`), keep that.
                if !std::mem::take(&mut self.results_presorted) {
                    inds.sort_by_key(|i| std::cmp::Reverse(i.confidence));
                }
                // Keep the full pulled set so filters span all of it; cap only
                // what's shown to the collect's `--head` (if any).
                let total = inds.len();
                self.all_indicators = inds;
                self.indicators = self.cap_to_view(self.all_indicators.clone());
                let shown = self.indicators.len();
                self.reselect();
                self.filter_form = FilterForm::default(); // new result set starts unfiltered
                self.query_progress = None; // the collect finished — retire its gauge
                self.download = None; // a fresh query clears the old progress bar
                self.status = if shown < total {
                    format!(
                        "showing {shown} of {total} (head {shown}) — filters apply to all {total} · D download all"
                    )
                } else {
                    format!("{total} indicator(s) — j/k browse · `filter …` narrow · D download all")
                };
            }
            Msg::Error(e) => {
                self.pending_class = None; // a failed collect must not misclassify a later download
                self.results_presorted = false; // don't carry the flag into the next query
                self.query_progress = None; // clear the gauge — the query is over
                self.status = format!("error: {e}");
            }
            Msg::Status(s) => self.status = s,
            Msg::Progress(p) => {
                self.status = if p.total > 0 {
                    format!("collecting {}/{} …", p.done, p.total)
                } else {
                    "collecting …".to_string()
                };
                self.query_progress = Some(p);
            }
            Msg::Trends(t) => {
                let n = t.len();
                self.trends = t;
                self.show_trending = n > 0;
                self.status = if n == 0 {
                    "no active families found — is ThreatFox on? (K to add ABUSE_CH_AUTH_KEY)"
                        .to_string()
                } else {
                    format!("{n} active families — type `collect <name>` to pull one · Esc closes")
                };
            }
            Msg::Download(p) => {
                self.status = if p.done >= p.total {
                    format!(
                        "download complete — {}/{} saved ({} verified, {} not found, {} failed) -> {}/",
                        p.saved, p.total, p.verified, p.not_found, p.failed, self.samples_dir
                    )
                } else {
                    format!("downloading {}/{} …", p.done, p.total)
                };
                self.download = Some(p);
            }
        }
    }
}

/// Parse a query-bar line into a [`Request`]. A bare value (no verb) enriches.
fn parse_query(q: &str) -> Result<Request, String> {
    let parts: Vec<&str> = q.split_whitespace().collect();
    match parts.first().copied() {
        Some("enrich") => {
            let value = parts.get(1).ok_or("`enrich` needs a value")?;
            Ok(Request::Enrich(RawIoc::new(*value)))
        }
        Some("collect") => {
            // The entity name may be several words (e.g. `Pioneer Kitten`, `Wizard
            // Spider`): consume tokens until the first option flag, then join them.
            let mut i = 1;
            let mut name_parts = Vec::new();
            while i < parts.len() && !parts[i].starts_with('-') {
                name_parts.push(parts[i]);
                i += 1;
            }
            if name_parts.is_empty() {
                return Err("`collect` needs a name".to_string());
            }
            let name = name_parts.join(" ");
            let mut kind = "malware";
            let mut filters = Filters::default();
            while i < parts.len() {
                let val = || parts.get(i + 1).copied();
                match parts[i] {
                    "--kind" | "-k" => {
                        kind = val().ok_or("`--kind` needs a value")?;
                        i += 2;
                    }
                    "--limit" | "-l" => {
                        let n = val().ok_or("`--limit` needs a number")?;
                        filters.max_results =
                            Some(n.parse().map_err(|_| "`--limit` must be a number")?);
                        i += 2;
                    }
                    "--tag" => {
                        filters.tag = Some(val().ok_or("`--tag` needs a value")?.to_string());
                        i += 2;
                    }
                    "--type" => {
                        filters.ioc_type = Some(val().ok_or("`--type` needs a value")?.to_string());
                        i += 2;
                    }
                    "--min-confidence" | "-m" => {
                        let n = val().ok_or("`--min-confidence` needs a number")?;
                        filters.min_confidence =
                            Some(n.parse().map_err(|_| "`--min-confidence` must be 0-100")?);
                        i += 2;
                    }
                    "--all-url-endpoints" | "--all-endpoints" => {
                        filters.dedupe_url_hosts = false;
                        i += 1;
                    }
                    other => return Err(format!("unknown option `{other}`")),
                }
            }
            Ok(Request::Collect {
                entity: ThreatEntity::new(name, crate::parse_kind(kind)),
                filters,
            })
        }
        Some(_) => Ok(Request::Enrich(RawIoc::new(q.trim()))),
        None => Err("empty query".to_string()),
    }
}

fn ui(f: &mut Frame, app: &mut App) {
    // A one-line progress gauge slots in above the footer while a download or a
    // collect is in flight (a download takes precedence if both are somehow set).
    let downloading = app.download.is_some();
    let querying = app.query_progress.is_some();
    let mut constraints = vec![Constraint::Length(3), Constraint::Min(0)];
    if downloading || querying {
        constraints.push(Constraint::Length(1));
    }
    constraints.push(Constraint::Length(1));
    let rows = Layout::vertical(constraints).split(f.area());
    let footer_area = rows[rows.len() - 1];

    // Query bar.
    let editing = matches!(app.mode, Mode::Input);
    let bar_style = if editing {
        Style::new().fg(Color::Yellow)
    } else {
        Style::new().fg(Color::DarkGray)
    };
    let bar = Paragraph::new(format!("query> {}", app.input)).block(
        Block::bordered()
            .border_style(bar_style)
            .title("ThreatHarvester"),
    );
    f.render_widget(bar, rows[0]);
    if editing {
        let x = rows[0].x + 8 + app.input.chars().count() as u16;
        f.set_cursor_position((x, rows[0].y + 1));
    }

    // Left list / right detail.
    let cols =
        Layout::horizontal([Constraint::Percentage(42), Constraint::Percentage(58)]).split(rows[1]);

    let items: Vec<ListItem> = app
        .indicators
        .iter()
        .map(|ind| {
            let color = conf_color(ind.confidence);
            ListItem::new(Line::from(vec![
                Span::styled("● ", Style::new().fg(color)),
                Span::styled(format!("{:>3} ", ind.confidence), Style::new().fg(color)),
                Span::styled(
                    ind.indicator_type.as_tag().to_string(),
                    Style::new().fg(Color::DarkGray),
                ),
                Span::raw(format!(" {}", truncate(&ind.value, 24))),
            ]))
        })
        .collect();
    let list = List::new(items)
        .block(Block::bordered().title(format!("Indicators ({})", app.indicators.len())))
        .highlight_style(
            Style::new()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");
    f.render_stateful_widget(list, cols[0], &mut app.list);

    let detail = Paragraph::new(detail_lines(app))
        .block(Block::bordered().title("Detail"))
        .wrap(Wrap { trim: false });
    f.render_widget(detail, cols[1]);

    // Footer: status + context help.
    let help = match app.mode {
        Mode::Input => "Enter run · ↑/↓ history · Esc cancel · type `help`",
        Mode::Filter => "Tab/↑↓ field · ←/→ change · Space toggle type · Enter apply · Esc cancel",
        Mode::Keys => "Tab/↑↓ source · type key · Enter save · Esc close",
        Mode::Browse => {
            "i search · f filter · K keys · j/k move · e export · d/D download · ? help · q quit"
        }
    };
    // Download progress gauge (rows[2] when present, just above the footer).
    if let Some(p) = &app.download {
        let ratio = if p.total > 0 {
            (p.done as f64 / p.total as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let complete = p.done >= p.total;
        let label = if complete {
            format!(
                "done — {}/{} saved · {} verified · {} not found · {} failed",
                p.saved, p.total, p.verified, p.not_found, p.failed
            )
        } else {
            format!(
                "downloading {}/{}  ({} saved, {} verified)",
                p.done, p.total, p.saved, p.verified
            )
        };
        let gauge = Gauge::default()
            .gauge_style(Style::new().fg(if complete { Color::Green } else { Color::Cyan }))
            .ratio(ratio)
            .label(label);
        f.render_widget(gauge, rows[2]);
    } else if let Some(p) = &app.query_progress {
        // Collect fan-out gauge: fills as sources/families report in. `total` is
        // 0 for the brief window before the fan-out width is known.
        let ratio = if p.total > 0 {
            (p.done as f64 / p.total as f64).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let label = if p.total > 0 {
            format!("collecting {}/{} …", p.done, p.total)
        } else {
            "collecting …".to_string()
        };
        let gauge = Gauge::default()
            .gauge_style(Style::new().fg(Color::Cyan))
            .ratio(ratio)
            .label(label);
        f.render_widget(gauge, rows[2]);
    }

    let footer = Line::from(vec![
        Span::styled(format!(" {} ", app.status), Style::new().fg(Color::Cyan)),
        Span::styled(format!("  {help}"), Style::new().fg(Color::DarkGray)),
    ]);
    f.render_widget(Paragraph::new(footer), footer_area);

    // Help overlay, drawn last so it sits above the results.
    if app.show_help {
        let area = centered_rect(72, 82, f.area());
        f.render_widget(Clear, area);
        let panel = Paragraph::new(help_lines())
            .block(
                Block::bordered()
                    .border_style(Style::new().fg(Color::Yellow))
                    .title("Help — commands & keys (? or Esc to close)"),
            )
            .wrap(Wrap { trim: false });
        f.render_widget(panel, area);
    }

    // Filter panel overlay, with a live count of what the draft would keep.
    if matches!(app.mode, Mode::Filter) {
        let area = centered_rect(58, 82, f.area());
        f.render_widget(Clear, area);
        let total = app.all_indicators.len();
        let count = app.filter_form.match_count(&app.all_indicators);
        let panel = Paragraph::new(filter_panel_lines(&app.filter_form))
            .block(
                Block::bordered()
                    .border_style(Style::new().fg(Color::Yellow))
                    .title(format!("Filter — {count} of {total} match")),
            )
            .wrap(Wrap { trim: false });
        f.render_widget(panel, area);
    }

    // API keys panel overlay.
    if matches!(app.mode, Mode::Keys) {
        let area = centered_rect(72, 74, f.area());
        f.render_widget(Clear, area);
        let panel = Paragraph::new(keys_panel_lines(app))
            .block(
                Block::bordered()
                    .border_style(Style::new().fg(Color::Yellow))
                    .title("API Keys — saved to .env (Esc to close)"),
            )
            .wrap(Wrap { trim: false });
        f.render_widget(panel, area);
    }

    // Trending families overlay — read a name here, then `collect` it.
    if app.show_trending {
        let area = centered_rect(78, 84, f.area());
        f.render_widget(Clear, area);
        let panel = Paragraph::new(trending_panel_lines(&app.trends))
            .block(
                Block::bordered()
                    .border_style(Style::new().fg(Color::Yellow))
                    .title("Trending families — type `collect <name>` (Esc to close)"),
            )
            .wrap(Wrap { trim: false });
        f.render_widget(panel, area);
    }
}

/// The trending overlay's rows: the most-active families, ranked by distinct
/// IOC count, with the IOC types each carries (pick ones showing `domain`/`ipv4`
/// for C2 network indicators) and when they were last seen.
fn trending_panel_lines(trends: &[FamilyTrend]) -> Vec<Line<'static>> {
    const SHOWN: usize = 40;
    // The date part of a "YYYY-MM-DD HH:MM:SS UTC" timestamp — enough for the
    // overlay, and short enough that rows never wrap on a normal terminal.
    let day = |ts: &Option<String>| {
        ts.as_deref()
            .map(|s| s.split_whitespace().next().unwrap_or(s).to_string())
            .unwrap_or_else(|| "-".to_string())
    };
    let mut lines = vec![
        Line::from(""),
        Line::from(Span::styled(
            format!("  {:>6}  {:<24} {:<16} LAST SEEN", "IOCS", "FAMILY", "TYPES"),
            Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        )),
    ];
    for t in trends.iter().take(SHOWN) {
        lines.push(Line::from(vec![
            Span::styled(
                format!("  {:>6}  ", t.ioc_count),
                Style::new().fg(Color::Green),
            ),
            Span::styled(
                format!("{:<24} ", truncate(&t.name, 23)),
                Style::new().fg(Color::White),
            ),
            Span::styled(
                format!("{:<16} ", truncate(&t.ioc_types.join(","), 15)),
                Style::new().fg(Color::DarkGray),
            ),
            Span::styled(day(&t.last_seen), Style::new().fg(Color::DarkGray)),
        ]));
    }
    if trends.len() > SHOWN {
        lines.push(Line::from(Span::styled(
            format!("  … and {} more (narrow with `trending --last-days N`)", trends.len() - SHOWN),
            Style::new().fg(Color::DarkGray),
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "  For C2 network IOCs pick a family showing domain / ipv4, then:",
        Style::new().fg(Color::DarkGray),
    )));
    lines.push(Line::from(Span::styled(
        "  collect \"<name>\" --type ipv4     (or --type domain)",
        Style::new().fg(Color::White),
    )));
    lines
}

/// The keys panel: one row per source with its set/unset status, the selected
/// row showing the value being typed (masked). Never echoes a stored secret.
fn keys_panel_lines(app: &App) -> Vec<Line<'static>> {
    let statuses = keys::statuses();
    let mut lines = vec![Line::from("")];
    for (i, st) in statuses.iter().enumerate() {
        let selected = i == app.keys_sel;
        let marker = if selected { "▶ " } else { "  " };
        let value = if selected && !app.keys_input.is_empty() {
            // Show typed input masked by length, so shoulder-surfers see nothing.
            format!("typing: {}", "•".repeat(app.keys_input.chars().count()))
        } else if st.set {
            format!("set ({})", st.masked)
        } else {
            "not set".to_string()
        };
        let name_style = if selected {
            Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD)
        } else {
            Style::new().fg(Color::White)
        };
        let val_style = if st.set {
            Style::new().fg(Color::Green)
        } else {
            Style::new().fg(Color::DarkGray)
        };
        lines.push(Line::from(vec![
            Span::styled(format!("{marker}{:<16}", st.slug), name_style),
            Span::styled(value, val_style),
        ]));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "  Tab/↑↓ pick source · type the key · Enter save · Esc close",
        Style::new().fg(Color::DarkGray),
    )));
    lines.push(Line::from(Span::styled(
        "  keys are written to .env and take effect immediately",
        Style::new().fg(Color::DarkGray),
    )));
    lines
}

/// The filter panel's field rows, highlighting the focused one.
fn filter_panel_lines(form: &FilterForm) -> Vec<Line<'static>> {
    let row = |focused: bool, label: &str, value: String| {
        let val_style = if focused {
            Style::new().fg(Color::Yellow).add_modifier(Modifier::BOLD)
        } else {
            Style::new().fg(Color::White)
        };
        let marker = if focused { "▶ " } else { "  " };
        Line::from(vec![
            Span::styled(
                format!("{marker}{label:<9} "),
                Style::new().fg(Color::DarkGray),
            ),
            Span::styled(value, val_style),
        ])
    };
    let f = form.focus;
    let shown = |s: &str| if s.is_empty() { "…".to_string() } else { s.to_string() };
    let days = if form.last_days == 0 {
        "off".to_string()
    } else {
        format!("{} days", form.last_days)
    };
    // Type: the ←/→ cursor tag in ‹ ›, then a summary of what's selected.
    let cursor_tag = TYPE_CHOICES[form.type_cursor];
    let selected = form.selected_types();
    let type_summary = if selected.is_empty() {
        "any".to_string()
    } else {
        selected.join(",")
    };
    let type_val = format!("‹{cursor_tag}›  ✓ {type_summary}");
    let head = if form.head == 0 {
        "off".to_string()
    } else {
        form.head.to_string()
    };
    let urls = if form.url_all_endpoints {
        "all endpoints"
    } else {
        "one per host"
    };
    vec![
        Line::from(""),
        row(f == 0, "Type", type_val),
        row(f == 1, "Min conf", format!("[ {} ]", form.min_conf)),
        row(f == 2, "Tag", format!("[ {} ]", shown(&form.tag))),
        row(f == 3, "Search", format!("[ {} ]", shown(&form.search))),
        row(f == 4, "Last", format!("[ {days} ]")),
        row(f == 5, "Sort", format!("‹ {} ›", SORT_CHOICES[form.sort_idx])),
        row(f == 6, "Head", format!("[ {head} ]")),
        row(f == 7, "URLs", format!("‹ {urls} ›")),
        Line::from(""),
        Line::from(Span::styled(
            "  Tab/↑↓ field · ←/→ change · type to edit",
            Style::new().fg(Color::DarkGray),
        )),
        Line::from(Span::styled(
            "  Space toggles the cursored type",
            Style::new().fg(Color::DarkGray),
        )),
        Line::from(Span::styled(
            "  Enter apply · Esc cancel",
            Style::new().fg(Color::DarkGray),
        )),
    ]
}

/// Does a bare `filter` needle match this indicator? Matches the type tag, the
/// value, or any tag — plus the convenience synonyms malware/sample/hash/file/
/// binary, which mean "any file-hash indicator", so `filter malware` shows the
/// samples the way people expect. `needle` must already be lowercased.
fn needle_matches(ind: &Indicator, needle: &str) -> bool {
    const FILE_WORDS: &[&str] = &[
        "malware", "malwares", "sample", "samples", "hash", "hashes", "file", "files", "binary",
        "binaries",
    ];
    let tag = ind.indicator_type.as_tag();
    if FILE_WORDS.contains(&needle) {
        return matches!(tag, "sha256" | "md5" | "sha1" | "sha512");
    }
    tag.contains(needle)
        || ind.value.to_lowercase().contains(needle)
        || ind.tags.iter().any(|t| t.to_lowercase().contains(needle))
}

/// Parse the options of a `filter …` line (everything after the verb) into a
/// [`Filters`] plus an optional free-text needle matched against value/tags.
fn parse_filter(parts: &[&str]) -> Result<(Filters, Option<String>), String> {
    let mut filters = Filters::default();
    let mut needle: Option<String> = None;
    let mut i = 0;
    while i < parts.len() {
        let val = || parts.get(i + 1).copied();
        match parts[i] {
            "--type" => {
                filters.ioc_type = Some(val().ok_or("`--type` needs a value")?.to_string());
                i += 2;
            }
            "--tag" => {
                filters.tag = Some(val().ok_or("`--tag` needs a value")?.to_string());
                i += 2;
            }
            "--min-confidence" | "-m" => {
                let n = val().ok_or("`--min-confidence` needs a number")?;
                filters.min_confidence =
                    Some(n.parse().map_err(|_| "`--min-confidence` must be 0-100")?);
                i += 2;
            }
            "--since" => {
                filters.since = Some(val().ok_or("`--since` needs a YYYY-MM-DD date")?.to_string());
                i += 2;
            }
            "--last-days" => {
                let n = val().ok_or("`--last-days` needs a number")?;
                filters.since = Some(since_days_ago(
                    n.parse().map_err(|_| "`--last-days` must be a number")?,
                ));
                i += 2;
            }
            "--head" => {
                let n = val().ok_or("`--head` needs a number")?;
                filters.head = Some(n.parse().map_err(|_| "`--head` must be a number")?);
                i += 2;
            }
            "--sort" => {
                let v = val().ok_or("`--sort` needs a value")?;
                filters.sort = Some(parse_sort(v).ok_or("`--sort` must be recent|confidence")?);
                i += 2;
            }
            "--all-url-endpoints" | "--all-endpoints" => {
                filters.dedupe_url_hosts = false;
                i += 1;
            }
            other if other.starts_with('-') => return Err(format!("unknown option `{other}`")),
            // A bare word is a substring match on the indicator value or tags.
            other => {
                needle = Some(other.to_string());
                i += 1;
            }
        }
    }
    Ok((filters, needle))
}

/// Map a `--sort` value to a [`Sort`] mode (`None` if unrecognized).
fn parse_sort(s: &str) -> Option<Sort> {
    match s.to_lowercase().as_str() {
        "recent" | "recency" | "latest" | "newest" => Some(Sort::Recent),
        "confidence" | "conf" => Some(Sort::Confidence),
        _ => None,
    }
}

/// Is this query the user asking for the command reference?
fn is_help(q: &str) -> bool {
    matches!(
        q.trim().to_ascii_lowercase().as_str(),
        "help" | "?" | "commands"
    )
}

/// The help overlay contents: usable commands, collect options, keys, examples.
fn help_lines() -> Vec<Line<'static>> {
    let head = |s: &str| {
        Line::from(Span::styled(
            s.to_string(),
            Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        ))
    };
    let row = |c: &str, d: &str| {
        Line::from(vec![
            Span::styled(format!("  {c:<32}"), Style::new().fg(Color::White)),
            Span::styled(d.to_string(), Style::new().fg(Color::DarkGray)),
        ])
    };
    vec![
        head("COMMANDS  (type in the query bar)"),
        row(
            "enrich <ioc>",
            "reputation for one IP / domain / URL / hash / BTC",
        ),
        row(
            "collect <name>",
            "find IOCs for an actor / malware / campaign",
        ),
        row(
            "trending [--last-days N]",
            "list families active now (no names needed)",
        ),
        row(
            "collect trending [--top N]",
            "collect across the top-N active families",
        ),
        row(
            "filter <opts> <text>",
            "narrow current results (no re-query)",
        ),
        row("filter malware", "bare word: matches type/value/tags"),
        row("  ", "(malware/samples/hash -> file hashes)"),
        row(
            "exclude <opts> <text>",
            "drop matching rows (inverse of filter; stacks)",
        ),
        row(
            "exclude keylogger",
            "e.g. strip Snake Keylogger from a Turla collect",
        ),
        row("filter / exclude clear", "restore the full result set"),
        row(
            "export [fmt] [path]",
            "write current view: json|csv|stix|misp|txt",
        ),
        row("  ", "txt = one IOC value per line (blocklists)"),
        row(
            "bundle [fmt]",
            "format for D's per-type lists (default txt)",
        ),
        row("dir <path>", "set the download folder for d / D"),
        row(
            "<value>",
            "a bare value enriches (same as `enrich <value>`)",
        ),
        row("help  ·  ?", "show this screen"),
        Line::from(""),
        head("COLLECT / FILTER OPTIONS"),
        row(
            "--kind actor|malware|campaign",
            "(collect) how to treat the name",
        ),
        row("--limit N   (-l)", "(collect) cap results per source"),
        row(
            "--tag TEXT",
            "keep indicators tagged TEXT (e.g. ransomware)",
        ),
        row("--type T[,T…]", "types: sha256 md5 sha1 ipv4 ipv6 domain url btc"),
        row("  ", "list keeps any, e.g. --type ipv4,ipv6,domain,url"),
        row("--min-confidence N   (-m)", "keep confidence >= N (0-100)"),
        row("--since YYYY-MM-DD", "keep indicators seen on/after a date"),
        row("--last-days N", "keep only the last N days (the latest)"),
        row("--sort recent|confidence", "order the results"),
        row("--head N", "keep the first N (e.g. --sort recent --head 400)"),
        row("--all-url-endpoints", "keep every URL (default: one per host)"),
        row("  ", "(filter keeps matches; exclude drops them)"),
        Line::from(""),
        head("KEYS"),
        row("i  ·  /", "focus the query bar"),
        row("↑ / ↓  (in the bar)", "recall previous / next command"),
        row("f", "filter panel: type(s), conf, tag, search, since, sort, head, urls"),
        row("K", "open the API keys panel (set keys → .env)"),
        row("j / k   (down/up)", "move selection"),
        row("e", "quick-export results to th-export.json"),
        row("d", "download selected SHA-256 sample"),
        row("D", "dump view: per-type lists + all SHA-256 samples"),
        row("?  ·  h", "toggle this help"),
        row("q", "quit   (Ctrl-C anywhere)"),
        Line::from(""),
        head("EXAMPLES"),
        row("collect Akira", "collect a family, then narrow it:"),
        row(
            "filter --type sha256 --min-confidence 80",
            "keep strong sample hashes",
        ),
        row(
            "dir C:\\Users\\me\\Desktop\\Ransomware Samples",
            "point downloads at your folder",
        ),
        row("D", "download all the filtered samples"),
        row(
            "collect Turla -k actor",
            "fans out to Snake/ComRAT/Kazuar/… ",
        ),
        row(
            "exclude keylogger",
            "drop the unrelated Snake Keylogger noise",
        ),
        Line::from(""),
        Line::from(Span::styled(
            "  logs (source failures, download outcomes) -> threatharvester.log",
            Style::new().fg(Color::DarkGray),
        )),
    ]
}

/// A rectangle centered in `area`, sized to a percentage of width/height.
fn centered_rect(pct_x: u16, pct_y: u16, area: Rect) -> Rect {
    let vertical = Layout::vertical([
        Constraint::Percentage((100 - pct_y) / 2),
        Constraint::Percentage(pct_y),
        Constraint::Percentage((100 - pct_y) / 2),
    ])
    .split(area);
    Layout::horizontal([
        Constraint::Percentage((100 - pct_x) / 2),
        Constraint::Percentage(pct_x),
        Constraint::Percentage((100 - pct_x) / 2),
    ])
    .split(vertical[1])[1]
}

fn detail_lines(app: &App) -> Vec<Line<'static>> {
    let Some(ind) = app.selected() else {
        return vec![Line::from(Span::styled(
            "no indicator selected",
            Style::new().fg(Color::DarkGray),
        ))];
    };

    let label = |s: &str| Span::styled(format!("{s:<10}"), Style::new().fg(Color::DarkGray));
    let mut lines = vec![
        Line::from(vec![label("value"), Span::raw(ind.value.clone())]),
        Line::from(vec![
            label("type"),
            Span::raw(ind.indicator_type.as_tag().to_string()),
        ]),
        Line::from(vec![
            label("confidence"),
            Span::styled(
                ind.confidence.to_string(),
                Style::new()
                    .fg(conf_color(ind.confidence))
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled("SOURCES", Style::new().fg(Color::Cyan))),
    ];
    for o in &ind.observations {
        let mut spans = vec![
            Span::raw(format!("  {:<14}", o.source)),
            Span::styled(
                format!("{:>3}", o.confidence),
                Style::new().fg(conf_color(o.confidence)),
            ),
        ];
        if let Some((k, v)) = o.context.iter().next() {
            spans.push(Span::styled(
                format!("  {k}={v}"),
                Style::new().fg(Color::DarkGray),
            ));
        }
        lines.push(Line::from(spans));
    }

    if !ind.attack_patterns.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "ATT&CK",
            Style::new().fg(Color::Cyan),
        )));
        let ids = ind
            .attack_patterns
            .iter()
            .map(|p| p.technique_id.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(Line::from(format!("  {ids}")));
    }

    if !ind.relationships.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("EDGES ({})", ind.relationships.len()),
            Style::new().fg(Color::Cyan),
        )));
        for r in ind.relationships.iter().take(6) {
            lines.push(Line::from(Span::styled(
                format!("  {:?} → {}", r.kind, truncate(&r.target_value, 30)),
                Style::new().fg(Color::DarkGray),
            )));
        }
    }

    if !ind.tags.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "TAGS",
            Style::new().fg(Color::Cyan),
        )));
        lines.push(Line::from(format!(
            "  {}",
            truncate(&ind.tags.join(", "), 200)
        )));
    }
    lines
}

fn conf_color(c: u8) -> Color {
    match c {
        80..=100 => Color::Green,
        50..=79 => Color::Yellow,
        _ => Color::Gray,
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() > max {
        format!(
            "{}…",
            s.chars().take(max.saturating_sub(1)).collect::<String>()
        )
    } else {
        s.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_enrich_and_bare_value() {
        assert!(matches!(
            parse_query("enrich 1.2.3.4"),
            Ok(Request::Enrich(_))
        ));
        assert!(matches!(parse_query("1.2.3.4"), Ok(Request::Enrich(_))));
    }

    #[test]
    fn parses_collect_with_options() {
        let r = parse_query("collect LockBit --kind actor --limit 20").unwrap();
        match r {
            Request::Collect { entity, filters } => {
                assert_eq!(entity.name, "LockBit");
                assert_eq!(filters.max_results, Some(20));
            }
            _ => panic!("expected collect"),
        }
    }

    #[test]
    fn parses_collect_multiword_name() {
        // A multi-word actor name (no quotes) is joined, and trailing options
        // still parse after it.
        let r = parse_query("collect Pioneer Kitten --kind actor").unwrap();
        match r {
            Request::Collect { entity, .. } => {
                assert_eq!(entity.name, "Pioneer Kitten");
                assert_eq!(
                    entity.kind,
                    threat_harvester::model::entity::EntityKind::Actor
                );
            }
            _ => panic!("expected collect"),
        }
        // Name only, no options.
        let r = parse_query("collect Wizard Spider").unwrap();
        match r {
            Request::Collect { entity, .. } => assert_eq!(entity.name, "Wizard Spider"),
            _ => panic!("expected collect"),
        }
        // Missing name is still an error.
        assert!(parse_query("collect --kind actor").is_err());
    }

    #[test]
    fn rejects_bad_options() {
        assert!(parse_query("collect X --limit abc").is_err());
        assert!(parse_query("collect X --bogus").is_err());
        assert!(parse_query("").is_err());
    }

    #[test]
    fn parses_filter_options_and_needle() {
        let (f, needle) = parse_filter(&["--type", "sha256", "--min-confidence", "80"]).unwrap();
        assert_eq!(f.ioc_type.as_deref(), Some("sha256"));
        assert_eq!(f.min_confidence, Some(80));
        assert!(needle.is_none());

        let (f, needle) = parse_filter(&["--tag", "ransomware", "akira"]).unwrap();
        assert_eq!(f.tag.as_deref(), Some("ransomware"));
        assert_eq!(needle.as_deref(), Some("akira"));

        assert!(parse_filter(&["--min-confidence", "abc"]).is_err());
        assert!(parse_filter(&["--bogus"]).is_err());
    }

    #[test]
    fn needle_malware_synonym_matches_hashes_only() {
        let mk = |ty| Indicator {
            value: "v".into(),
            indicator_type: ty,
            confidence: 90,
            tags: Vec::new(),
            attack_patterns: Vec::new(),
            relationships: Vec::new(),
            observations: Vec::new(),
        };
        // "malware" → any file-hash indicator, not IPs/domains.
        assert!(needle_matches(&mk(IndicatorType::Sha256), "malware"));
        assert!(needle_matches(&mk(IndicatorType::Md5), "sample"));
        assert!(!needle_matches(&mk(IndicatorType::IPv4), "malware"));
        // A bare word also matches the type tag itself.
        assert!(needle_matches(&mk(IndicatorType::IPv4), "ipv4"));
        assert!(!needle_matches(&mk(IndicatorType::Sha256), "ipv4"));
    }

    #[test]
    fn recognizes_help_queries() {
        assert!(is_help("help"));
        assert!(is_help("  HELP "));
        assert!(is_help("?"));
        assert!(is_help("commands"));
        assert!(!is_help("collect X"));
        assert!(!is_help("1.2.3.4"));
    }

    #[test]
    fn truncate_respects_char_boundaries() {
        assert_eq!(truncate("abcdef", 4), "abc…");
        assert_eq!(truncate("abc", 4), "abc");
    }

    fn mk_ind(ty: IndicatorType, conf: u8, tags: &[&str]) -> Indicator {
        Indicator {
            value: "v".into(),
            indicator_type: ty,
            confidence: conf,
            tags: tags.iter().map(|s| s.to_string()).collect(),
            attack_patterns: Vec::new(),
            relationships: Vec::new(),
            observations: Vec::new(),
        }
    }

    #[test]
    fn empty_form_keeps_everything() {
        let form = FilterForm::default();
        let (filters, needle) = form.to_filters();
        assert!(filters.ioc_type.is_none() && filters.tag.is_none());
        assert!(filters.min_confidence.is_none() && needle.is_none());
        let all = vec![
            mk_ind(IndicatorType::Url, 10, &[]),
            mk_ind(IndicatorType::Sha256, 90, &["conti"]),
        ];
        assert_eq!(form.match_count(&all), 2);
    }

    #[test]
    fn form_type_and_confidence_narrow_the_set() {
        // Select the sha256 type toggle, and min conf 80 via ←/→ nudges.
        let mut form = FilterForm::default();
        let sha_idx = TYPE_CHOICES.iter().position(|t| *t == "sha256").unwrap();
        form.types[sha_idx] = true;
        form.focus = 1;
        for _ in 0..16 {
            form.adjust(1); // 16 * 5 = 80, clamped at 100
        }
        assert_eq!(form.min_conf, 80);
        let all = vec![
            mk_ind(IndicatorType::Sha256, 90, &[]), // kept
            mk_ind(IndicatorType::Sha256, 70, &[]), // dropped: too low
            mk_ind(IndicatorType::Url, 95, &[]),    // dropped: wrong type
        ];
        assert_eq!(form.match_count(&all), 1);
    }

    #[test]
    fn multi_type_toggles_keep_every_selected_type() {
        // Select ipv4 + domain: both kept, other types dropped. This is the panel
        // equivalent of `filter --type ipv4,domain`.
        let mut form = FilterForm::default();
        for t in ["ipv4", "domain"] {
            form.types[TYPE_CHOICES.iter().position(|x| *x == t).unwrap()] = true;
        }
        let (filters, _) = form.to_filters();
        assert_eq!(filters.ioc_type.as_deref(), Some("domain,ipv4"));
        let all = vec![
            mk_ind(IndicatorType::IPv4, 90, &[]),   // kept
            mk_ind(IndicatorType::Domain, 80, &[]), // kept
            mk_ind(IndicatorType::Url, 95, &[]),    // dropped
            mk_ind(IndicatorType::Sha256, 70, &[]), // dropped
        ];
        assert_eq!(form.match_count(&all), 2);
    }

    #[test]
    fn urls_field_toggles_endpoint_dedupe() {
        let mut form = FilterForm::default();
        // Default: dedupe on (one URL per host).
        let (filters, _) = form.to_filters();
        assert!(filters.dedupe_url_hosts);
        // URLs field (focus 7): ←/→ flips to "all endpoints".
        form.focus = 7;
        form.adjust(1);
        assert!(form.url_all_endpoints);
        let (filters, _) = form.to_filters();
        assert!(!filters.dedupe_url_hosts);
    }

    #[test]
    fn sort_and_head_carry_into_filters() {
        let mut form = FilterForm::default();
        // Sort field: off -> recent.
        form.focus = 5;
        form.adjust(1);
        // Head field: type 400.
        form.focus = 6;
        for c in "400".chars() {
            form.input_char(c);
        }
        assert_eq!(form.head, 400);
        let (filters, _) = form.to_filters();
        assert!(matches!(filters.sort, Some(Sort::Recent)));
        assert_eq!(filters.head, Some(400));
    }

    #[test]
    fn min_conf_digit_entry_and_backspace() {
        let mut form = FilterForm { focus: 1, ..Default::default() };
        form.input_char('9');
        form.input_char('5');
        assert_eq!(form.min_conf, 95);
        form.input_char('9'); // 959 -> clamped to 100
        assert_eq!(form.min_conf, 100);
        form.backspace(); // 100 / 10
        assert_eq!(form.min_conf, 10);
    }

    #[test]
    fn typed_text_lands_in_the_focused_field_only() {
        let mut form = FilterForm { focus: 2, ..Default::default() };
        form.input_char('l');
        form.input_char('b');
        assert_eq!(form.tag, "lb");
        assert!(form.search.is_empty());
        form.focus = 3;
        form.input_char('x');
        assert_eq!(form.search, "x");
        assert_eq!(form.tag, "lb"); // untouched
    }

    #[test]
    fn type_cursor_wraps_and_space_toggles_selection() {
        let mut form = FilterForm::default(); // focus 0, cursor 0
        form.adjust(-1); // wrap to the last type
        assert_eq!(form.type_cursor, TYPE_COUNT - 1);
        form.adjust(1); // back to the first
        assert_eq!(form.type_cursor, 0);
        // Space toggles the cursored type on, then off.
        form.input_char(' ');
        assert!(form.types[0]);
        assert_eq!(form.selected_types(), vec![TYPE_CHOICES[0]]);
        form.input_char(' ');
        assert!(!form.types[0]);
        assert!(form.selected_types().is_empty());
    }

    // --- End-to-end drive of the panel through the real key handler + renderer,
    // headless via ratatui's TestBackend (no PTY needed). ------------------------
    use ratatui::backend::TestBackend;

    fn press(app: &mut App, code: KeyCode) {
        app.on_key(KeyEvent::new(code, KeyModifiers::NONE));
    }

    fn headless_app() -> App {
        // An engine with no sources + default config never touches the network.
        let engine = Arc::new(Engine::new(vec![], Config::default()));
        let (tx, _rx) = mpsc::unbounded_channel();
        let mut app = App::new(engine, tx, Config::default());
        app.all_indicators = vec![
            mk_ind(IndicatorType::Sha256, 90, &["conti"]),
            mk_ind(IndicatorType::Sha256, 40, &["conti"]),
            mk_ind(IndicatorType::Url, 95, &["conti"]),
        ];
        app.indicators = app.all_indicators.clone();
        app.mode = Mode::Browse;
        app
    }

    #[test]
    fn f_opens_panel_and_keystrokes_filter_the_results() {
        let mut app = headless_app();

        press(&mut app, KeyCode::Char('f')); // open filter panel
        assert!(matches!(app.mode, Mode::Filter));

        // Type cursor starts on sha256; Space selects it.
        press(&mut app, KeyCode::Char(' '));
        assert!(app.filter_form.types[0]);
        assert_eq!(app.filter_form.selected_types(), vec!["sha256"]);

        press(&mut app, KeyCode::Tab); // -> Min conf
        press(&mut app, KeyCode::Char('8'));
        press(&mut app, KeyCode::Char('0')); // 80
        assert_eq!(app.filter_form.min_conf, 80);

        press(&mut app, KeyCode::Enter); // apply + close
        assert!(matches!(app.mode, Mode::Browse));

        // Only the sha256 with confidence >= 80 survives (the url and the low-conf
        // sha256 are dropped).
        assert_eq!(app.indicators.len(), 1);
        assert_eq!(app.indicators[0].indicator_type, IndicatorType::Sha256);
        assert_eq!(app.indicators[0].confidence, 90);
    }

    #[test]
    fn last_days_field_becomes_a_since_filter() {
        let mut app = headless_app();
        press(&mut app, KeyCode::Char('f'));
        for _ in 0..4 {
            press(&mut app, KeyCode::Tab); // Type -> Min conf -> Tag -> Search -> Last
        }
        assert_eq!(app.filter_form.focus, 4);
        press(&mut app, KeyCode::Char('3'));
        press(&mut app, KeyCode::Char('0'));
        assert_eq!(app.filter_form.last_days, 30);
        // ←/→ nudges by a day; Backspace drops a digit.
        press(&mut app, KeyCode::Right);
        assert_eq!(app.filter_form.last_days, 31);
        press(&mut app, KeyCode::Backspace);
        assert_eq!(app.filter_form.last_days, 3);

        let (filters, _) = app.filter_form.to_filters();
        let since = filters.since.expect("last_days should set `since`");
        assert_eq!(since.len(), 10); // YYYY-MM-DD
    }

    #[test]
    fn esc_cancels_without_touching_results() {
        let mut app = headless_app();
        press(&mut app, KeyCode::Char('f'));
        press(&mut app, KeyCode::Right); // stage a change
        press(&mut app, KeyCode::Esc); // back out
        assert!(matches!(app.mode, Mode::Browse));
        assert_eq!(app.indicators.len(), 3); // unchanged
    }

    #[test]
    fn k_opens_keys_panel_and_navigates() {
        let mut app = headless_app();
        press(&mut app, KeyCode::Char('K'));
        assert!(matches!(app.mode, Mode::Keys));
        assert_eq!(app.keys_sel, 0);

        // Typing builds the buffer; Tab moves to the next source and clears it.
        press(&mut app, KeyCode::Char('a'));
        press(&mut app, KeyCode::Char('b'));
        assert_eq!(app.keys_input, "ab");
        press(&mut app, KeyCode::Tab);
        assert_eq!(app.keys_sel, 1);
        assert_eq!(app.keys_input, "");

        // Up-wrap from row 1 → row 0; Esc closes.
        press(&mut app, KeyCode::Up);
        assert_eq!(app.keys_sel, 0);
        press(&mut app, KeyCode::Esc);
        assert!(matches!(app.mode, Mode::Browse));
    }

    #[test]
    fn renders_the_keys_panel_to_a_buffer() {
        let mut app = headless_app();
        press(&mut app, KeyCode::Char('K'));
        let backend = TestBackend::new(78, 24);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        terminal.draw(|f| ui(f, &mut app)).unwrap();
        let screen = format!("{}", terminal.backend());
        assert!(screen.contains("API Keys"));
        assert!(screen.contains("hybrid-analysis"));
        assert!(screen.contains("Enter save"));
        println!("\n{screen}");
    }

    #[test]
    fn trends_message_opens_overlay_and_renders() {
        let mut app = headless_app();
        // Simulate the background feed landing with two ranked families.
        app.apply(Msg::Trends(vec![
            FamilyTrend {
                name: "CobaltStrike".into(),
                ioc_count: 128,
                ioc_types: vec!["ipv4".into(), "domain".into()],
                last_seen: Some("2026-07-28 10:00:00 UTC".into()),
            },
            FamilyTrend {
                name: "AsyncRAT".into(),
                ioc_count: 41,
                ioc_types: vec!["ipv4".into()],
                last_seen: Some("2026-07-27 09:00:00 UTC".into()),
            },
        ]));
        assert!(app.show_trending);

        let backend = TestBackend::new(90, 24);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        terminal.draw(|f| ui(f, &mut app)).unwrap();
        let screen = format!("{}", terminal.backend());
        assert!(screen.contains("Trending families"));
        assert!(screen.contains("CobaltStrike"));
        assert!(screen.contains("AsyncRAT"));

        // Esc closes the overlay without quitting.
        assert!(!app.on_key(KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE)));
        assert!(!app.show_trending);
        println!("\n{screen}");
    }

    #[test]
    fn empty_trends_does_not_open_overlay() {
        let mut app = headless_app();
        app.apply(Msg::Trends(vec![]));
        assert!(!app.show_trending);
    }

    /// Drives the *real* TUI code path — `submit()` → background task →
    /// `engine.trends()` → `engine.collect_named()` → result channel → `apply()`
    /// — against the live ThreatFox feed, exactly as typing the command would.
    /// Ignored by default (needs network + ABUSE_CH_AUTH_KEY). Run with:
    ///   cargo test --bin threatharvester -- --ignored tui_collect_trending_live --nocapture
    #[tokio::test]
    #[ignore = "hits ThreatFox live; needs ABUSE_CH_AUTH_KEY"]
    async fn tui_collect_trending_live() {
        dotenv::dotenv().ok();
        let config = Config::load();
        let engine = Arc::new(Engine::new(sources::from_config(&config), config));
        let (tx, mut rx) = mpsc::unbounded_channel();
        let mut app = App::new(engine, tx, Config::default());
        app.mode = Mode::Browse;

        // Type the command and hit Enter (submit spawns the background task).
        app.input =
            "collect trending --type ipv4,ipv6,domain,url --sort recent --head 400".to_string();
        app.submit();

        // Wait for the task to deliver a message, then apply it as the UI would.
        let msg = tokio::time::timeout(std::time::Duration::from_secs(120), rx.recv())
            .await
            .expect("timed out waiting for results")
            .expect("result channel closed");
        app.apply(msg);

        println!(
            "TUI `collect trending` → {} indicators\n  status: {}",
            app.indicators.len(),
            app.status
        );
        // Show the type spread so we can eyeball that it's network IOCs.
        let mut by_type: std::collections::BTreeMap<&str, usize> = Default::default();
        for ind in &app.indicators {
            *by_type.entry(ind.indicator_type.as_tag()).or_default() += 1;
        }
        println!("  by type: {by_type:?}");

        assert!(
            !app.indicators.is_empty(),
            "TUI collect trending found nothing — status: {}",
            app.status
        );
        // The `--head 400` cap holds.
        assert!(
            app.indicators.len() <= 400,
            "expected <= 400 entries, got {}",
            app.indicators.len()
        );
        // Everything kept must be one of the four requested network types.
        for ind in &app.indicators {
            assert!(
                matches!(ind.indicator_type.as_tag(), "ipv4" | "ipv6" | "domain" | "url"),
                "unexpected type {} slipped through the --type filter",
                ind.indicator_type.as_tag()
            );
        }
        // `--sort recent`: each entry's newest sighting is <= the previous one's
        // (undated entries, if any, sort to the end).
        let dates: Vec<Option<String>> = app.indicators.iter().map(|i| i.last_seen()).collect();
        for pair in dates.windows(2) {
            if let [a, b] = pair {
                assert!(a >= b, "results not in descending recency: {a:?} then {b:?}");
            }
        }
    }

    #[test]
    fn view_head_caps_display_but_filter_spans_full_pulled_set() {
        let mut app = headless_app();
        // Simulate a `collect trending --sort recent --head 2` landing: the
        // engine returns the full set (5), the TUI caps the *view* to 2.
        app.results_presorted = true;
        app.view_head = Some(2);
        app.apply(Msg::Results(vec![
            mk_ind(IndicatorType::IPv4, 90, &[]),
            mk_ind(IndicatorType::IPv4, 85, &[]),
            mk_ind(IndicatorType::IPv4, 40, &[]),
            mk_ind(IndicatorType::IPv4, 95, &[]),
            mk_ind(IndicatorType::IPv4, 30, &[]),
        ]));
        // Full set retained; only 2 shown.
        assert_eq!(app.all_indicators.len(), 5);
        assert_eq!(app.indicators.len(), 2);

        // Filtering min-confidence >= 80 must run across ALL 5 (not just the 2
        // shown): 3 match, then the view cap of 2 applies → 2 shown, "of 5".
        app.input = "filter --min-confidence 80".to_string();
        app.submit();
        assert_eq!(app.indicators.len(), 2, "view head should still cap to 2");
        assert!(
            app.status.contains("of 5"),
            "filter should report the full pulled set as the denominator, got: {}",
            app.status
        );
        // And every shown row actually passes the filter (drawn from the full set).
        assert!(app.indicators.iter().all(|i| i.confidence >= 80));
    }

    #[test]
    fn export_txt_writes_one_value_per_line_from_the_current_view() {
        let mut app = headless_app();
        let mut a = mk_ind(IndicatorType::Domain, 90, &[]);
        a.value = "evil.example".into();
        let mut b = mk_ind(IndicatorType::IPv4, 80, &[]);
        b.value = "1.2.3.4".into();
        app.indicators = vec![a, b];

        let path = std::env::temp_dir().join("th-export-test-oneperline.txt");
        let path_str = path.to_str().unwrap().to_string();
        // `export txt <path>` — format token + explicit path, order-tolerant.
        app.input = format!("export txt {path_str}");
        app.submit();

        let written = std::fs::read_to_string(&path).unwrap();
        assert_eq!(written, "evil.example\n1.2.3.4\n");
        assert!(
            app.status.contains("exported 2 indicator(s)"),
            "unexpected status: {}",
            app.status
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn export_command_parses_format_and_path_in_any_order() {
        let mut app = headless_app();
        app.indicators = vec![mk_ind(IndicatorType::Domain, 90, &[])];
        let path = std::env::temp_dir().join("th-export-test-order.csv");
        let path_str = path.to_str().unwrap().to_string();
        // Path before format still resolves: token that isn't a format is the path.
        app.input = format!("export {path_str} csv");
        app.submit();
        let written = std::fs::read_to_string(&path).unwrap();
        assert!(written.starts_with("value,type,confidence"), "want CSV header");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn export_with_nothing_loaded_reports_empty() {
        let mut app = headless_app();
        app.indicators.clear();
        app.input = "export txt".to_string();
        app.submit();
        assert!(app.status.contains("nothing to export"), "got: {}", app.status);
    }

    #[test]
    fn write_type_lists_groups_values_into_one_file_per_type() {
        let mut app = headless_app();
        let mut h1 = mk_ind(IndicatorType::Sha256, 90, &[]);
        h1.value = "aa".into();
        let mut h2 = mk_ind(IndicatorType::Sha256, 80, &[]);
        h2.value = "bb".into();
        let mut ip = mk_ind(IndicatorType::IPv4, 70, &[]);
        ip.value = "1.2.3.4".into();
        let mut dom = mk_ind(IndicatorType::Domain, 60, &[]);
        dom.value = "evil.example".into();
        app.indicators = vec![h1, h2, ip, dom];

        let dir = std::env::temp_dir().join("th-bundle-test-types");
        let _ = std::fs::remove_dir_all(&dir);
        let written = app.write_type_lists(&dir).unwrap();

        // One file per distinct type, sorted by tag; counts reflect grouping.
        assert_eq!(
            written,
            vec![
                ("domain.txt".to_string(), 1),
                ("ipv4.txt".to_string(), 1),
                ("sha256.txt".to_string(), 2),
            ]
        );
        // The hashlist holds both hashes, one per line, in view order.
        let hashlist = std::fs::read_to_string(dir.join("sha256.txt")).unwrap();
        assert_eq!(hashlist, "aa\nbb\n");
        // Network types each get their own file.
        assert_eq!(
            std::fs::read_to_string(dir.join("ipv4.txt")).unwrap(),
            "1.2.3.4\n"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("domain.txt")).unwrap(),
            "evil.example\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn download_all_writes_lists_even_with_no_samples() {
        // A view of only network IOCs: nothing to fetch as a binary, but every
        // value must still land as a per-type list (the whole point for a
        // blocklist export). No SHA-256 means no async spawn either.
        let mut app = headless_app();
        let mut ip = mk_ind(IndicatorType::IPv4, 70, &[]);
        ip.value = "9.9.9.9".into();
        let mut url = mk_ind(IndicatorType::Url, 65, &[]);
        url.value = "http://bad.example/x".into();
        app.indicators = vec![ip, url];

        let dir = std::env::temp_dir().join("th-bundle-test-nosamples");
        let _ = std::fs::remove_dir_all(&dir);
        app.samples_dir = dir.to_str().unwrap().to_string();
        app.download_all();

        assert_eq!(
            std::fs::read_to_string(dir.join("ipv4.txt")).unwrap(),
            "9.9.9.9\n"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("url.txt")).unwrap(),
            "http://bad.example/x\n"
        );
        assert!(
            app.status.contains("no SHA-256 samples"),
            "status should note there was nothing to fetch: {}",
            app.status
        );
        // No download task was started (no samples), so the progress bar stays off.
        assert!(app.download.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_command_changes_the_list_format() {
        let mut app = headless_app();
        app.input = "bundle csv".to_string();
        app.submit();
        assert_eq!(app.bundle_format, Format::Csv);

        let mut ip = mk_ind(IndicatorType::IPv4, 70, &[]);
        ip.value = "1.1.1.1".into();
        app.indicators = vec![ip];
        let dir = std::env::temp_dir().join("th-bundle-test-csv");
        let _ = std::fs::remove_dir_all(&dir);
        let written = app.write_type_lists(&dir).unwrap();
        assert_eq!(written, vec![("ipv4.csv".to_string(), 1)]);
        let body = std::fs::read_to_string(dir.join("ipv4.csv")).unwrap();
        assert!(body.starts_with("value,type,confidence"), "want CSV header: {body}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_recalls_previous_commands_with_up_and_down() {
        let mut app = headless_app();
        // Two non-network commands (no async spawn). submit() clears the bar.
        app.input = "dir alpha".to_string();
        app.submit();
        app.input = "bundle csv".to_string();
        app.submit();
        assert_eq!(app.history, vec!["dir alpha", "bundle csv"]);
        assert!(app.input.is_empty(), "bar clears after submit");

        // ↑ walks back newest → oldest, then stops at the oldest.
        app.history_prev();
        assert_eq!(app.input, "bundle csv");
        app.history_prev();
        assert_eq!(app.input, "dir alpha");
        app.history_prev();
        assert_eq!(app.input, "dir alpha", "stays put at the oldest entry");

        // ↓ walks forward, then returns to the (empty) live line.
        app.history_next();
        assert_eq!(app.input, "bundle csv");
        app.history_next();
        assert_eq!(app.input, "", "past the newest → back to the live line");
        assert!(app.history_pos.is_none());
    }

    #[test]
    fn history_stashes_and_restores_an_in_progress_draft() {
        let mut app = headless_app();
        app.input = "dir alpha".to_string();
        app.submit();
        // Start typing something new, then browse up and back down.
        app.input = "coll".to_string();
        app.history_prev();
        assert_eq!(app.input, "dir alpha");
        app.history_next();
        assert_eq!(app.input, "coll", "the unfinished draft comes back");
    }

    #[test]
    fn history_skips_consecutive_duplicate_commands() {
        let mut app = headless_app();
        app.input = "dir a".to_string();
        app.submit();
        app.input = "dir a".to_string();
        app.submit();
        assert_eq!(app.history, vec!["dir a"], "a straight repeat isn't stored twice");
    }

    #[test]
    fn editing_a_recalled_command_detaches_from_history() {
        let mut app = headless_app();
        app.input = "dir a".to_string();
        app.submit();
        app.mode = Mode::Input;
        press(&mut app, KeyCode::Up); // recall "dir a"
        assert_eq!(app.input, "dir a");
        press(&mut app, KeyCode::Char('x')); // edit → detaches
        assert_eq!(app.input, "dir ax");
        assert!(app.history_pos.is_none());
        // ↓ now does nothing (we're on the live line, not browsing).
        press(&mut app, KeyCode::Down);
        assert_eq!(app.input, "dir ax");
    }

    #[test]
    fn collect_trending_rejects_bad_options_before_dispatch() {
        let mut app = headless_app();
        // Unknown option: status reports it and the results are left untouched.
        app.input = "collect trending --bogus".to_string();
        app.submit();
        assert!(app.status.contains("unknown option"));
        assert_eq!(app.indicators.len(), 3);

        // Non-numeric --top is rejected the same way (no network dispatch).
        app.input = "collect trending --top abc".to_string();
        app.submit();
        assert!(app.status.contains("`--top` needs a number"));
        assert_eq!(app.indicators.len(), 3);
    }

    #[test]
    fn renders_the_filter_panel_to_a_buffer() {
        let mut app = headless_app();
        press(&mut app, KeyCode::Char('f'));
        press(&mut app, KeyCode::Tab); // focus Min conf
        press(&mut app, KeyCode::Char('8'));
        press(&mut app, KeyCode::Char('0'));

        let backend = TestBackend::new(78, 22);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        terminal.draw(|f| ui(f, &mut app)).unwrap();
        let screen = format!("{}", terminal.backend());

        // The panel is on screen with its live match count and fields.
        assert!(screen.contains("Filter —"));
        assert!(screen.contains("Type"));
        assert!(screen.contains("Min conf"));
        assert!(screen.contains("Last"));
        assert!(screen.contains("Enter apply"));
        // Print it so `--nocapture` shows the actual rendered TUI.
        println!("\n{screen}");
    }
}
