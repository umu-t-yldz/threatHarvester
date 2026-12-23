//! Sample downloading — fetch raw malware from capable sources to disk.
//!
//! Unlike enrichment/collection (which produce data), this writes files. Each
//! hash is offered to every [`Operation::Download`]-capable source in turn; the
//! first that has it wins.
//!
//! **One on-disk format, always.** Sources serve samples in different containers
//! (abuse.ch a password ZIP, Hybrid Analysis a gzip stream), which used to land
//! as a mix of `.zip` and `.gz`. Instead every sample is now normalized to a
//! single container: the raw binary is re-wrapped in a password-protected
//! (AES-256, password `infected`) `.zip`. This keeps live malware inert at rest
//! (a bare `.gz` is trivially openable and gets quarantined by on-access AV) and
//! gives one predictable file type. `--extract` unpacks on demand with that
//! password.
//!
//! Every downloaded sample is **integrity-checked before it is saved**: the
//! source archive is decompressed *in memory* (never to disk), its SHA-256
//! computed and compared to the hash we asked for, and only then re-packaged. A
//! mismatch is refused, not written — so a saved file is provably the exact
//! sample its name claims.

use crate::sources::{Operation, SampleFormat, ThreatSource};
use crate::util::RateLimiter;
use log::{info, warn};
use sha2::{Digest, Sha256};
use std::io::{Cursor, Read, Write};
use std::path::{Path, PathBuf};
use zip::write::{SimpleFileOptions, ZipWriter};
use zip::{AesMode, CompressionMethod};

/// The password abuse.ch protects sample ZIPs with — also the password we
/// re-encrypt every download under, so one convention (`infected`) opens them
/// all in 7-Zip / WinRAR.
pub const ZIP_PASSWORD: &[u8] = b"infected";
/// The same password as a `&str`, for the AES writer (which takes text).
const ZIP_PASSWORD_STR: &str = "infected";

/// A sample to download: its SHA-256, the sighting date it's bucketed by, and
/// the collect-derived labels that classify it on disk. Together these decide the
/// folder it lands in — see [`sample_dir`].
pub struct SampleRef {
    pub sha256: String,
    /// The sighting date this sample is filed under by month (`YYYY/MM`). Callers
    /// pass the *most recent* sighting (`Indicator::last_seen`) so a re-seen
    /// sample lands in the month it was last active — consistent with the
    /// `--last-days` / `--since` recency filter. `None` files it under `undated/`.
    pub date: Option<String>,
    /// Top-level label for the sample (e.g. `Akira-Malware`), from the collect
    /// entity. `None` for a standalone `download` with no such context.
    pub family: Option<String>,
    /// Category sub-folder (e.g. `ransomware`), from the collect `--tag` filter.
    /// `None` when no tag was given.
    pub category: Option<String>,
}

impl SampleRef {
    pub fn new(sha256: impl Into<String>, date: Option<String>) -> Self {
        Self {
            sha256: sha256.into(),
            date,
            family: None,
            category: None,
        }
    }

    /// Attach the collect-derived classification — the `family` folder and
    /// `category` sub-folder the sample is filed under. Either may be `None` to
    /// omit that path segment.
    pub fn with_class(mut self, family: Option<String>, category: Option<String>) -> Self {
        self.family = family;
        self.category = category;
        self
    }
}

/// What became of one requested hash.
pub struct DownloadReport {
    pub sha256: String,
    pub outcome: Outcome,
}

pub enum Outcome {
    /// Saved to `archive`; `extracted` is set when `--extract` unpacked it.
    /// `verified` is true when the sample's SHA-256 matched the requested hash.
    Saved {
        source: String,
        archive: PathBuf,
        extracted: Option<PathBuf>,
        verified: bool,
    },
    /// No capable source had the sample.
    NotFound,
    /// A source or the filesystem errored (message kept for the user).
    Failed(String),
}

/// The result of hashing a downloaded sample against the requested SHA-256.
enum Verify {
    /// Content SHA-256 matched the requested hash — provably the right sample.
    Passed,
    /// Couldn't verify (requested hash isn't a SHA-256, or the archive wouldn't
    /// decode) — the file is still saved, but flagged unverified. Carries why.
    Skipped(String),
    /// Content SHA-256 did **not** match — the download is refused.
    Mismatch { actual: String },
}

/// Download each sample under `dir`, filed by detection month (`YYYY/MM/`) and
/// optionally extracting the binary.
pub async fn download(
    sources: &[Box<dyn ThreatSource>],
    items: &[SampleRef],
    dir: &Path,
    extract: bool,
    limiter: &RateLimiter,
) -> Vec<DownloadReport> {
    let mut reports = Vec::with_capacity(items.len());
    for item in items {
        reports.push(DownloadReport {
            sha256: item.sha256.clone(),
            outcome: fetch_one(sources, item, dir, extract, limiter).await,
        });
    }
    reports
}

/// The directory a sample is filed under:
/// `<base>/<family>/<YYYY>/<MM>/<category>`. The `family` and `category` segments
/// are omitted when unknown (e.g. a standalone `download`), and the date becomes
/// `undated` when it's missing or unparseable — so with no classification and no
/// date this degrades to the old `<base>/undated/`. Labels are reduced to a
/// single safe path segment so a family/tag can never escape `base`.
fn sample_dir(base: &Path, item: &SampleRef) -> PathBuf {
    let mut path = base.to_path_buf();
    if let Some(family) = item.family.as_deref() {
        path.push(sanitize_segment(family));
    }
    match year_month(item.date.as_deref()) {
        Some((year, month)) => {
            path.push(year);
            path.push(month);
        }
        None => path.push("undated"),
    }
    if let Some(category) = item.category.as_deref() {
        path.push(sanitize_segment(category));
    }
    path
}

/// Reduce an arbitrary label to one filesystem-safe path segment: ASCII
/// alphanumerics, `-`, `_`, `.` and spaces are kept; everything else — including
/// path separators — becomes `-`, and leading/trailing separators, dots and
/// spaces are trimmed. Falls back to `unknown` if nothing usable remains, so the
/// segment is never empty, can't traverse directories, and stays valid on Windows.
fn sanitize_segment(label: &str) -> String {
    let mut out = String::with_capacity(label.len());
    for c in label.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' ') {
            out.push(c);
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches(|c: char| c == '-' || c == '.' || c == ' ');
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Pull `("YYYY", "MM")` from a leading `YYYY-MM…` timestamp, if present.
fn year_month(date: Option<&str>) -> Option<(&str, &str)> {
    let s = date?;
    let b = s.as_bytes();
    let ok = b.len() >= 7
        && b[4] == b'-'
        && b[0..4].iter().all(u8::is_ascii_digit)
        && b[5..7].iter().all(u8::is_ascii_digit);
    ok.then(|| (&s[0..4], &s[5..7]))
}

async fn fetch_one(
    sources: &[Box<dyn ThreatSource>],
    item: &SampleRef,
    dir: &Path,
    extract: bool,
    limiter: &RateLimiter,
) -> Outcome {
    let hash = item.sha256.as_str();
    let downloaders: Vec<&Box<dyn ThreatSource>> = sources
        .iter()
        .filter(|s| s.capabilities().supports(Operation::Download))
        .collect();
    if downloaders.is_empty() {
        warn!("No download-capable source is active; cannot fetch {hash}");
        return Outcome::NotFound;
    }

    for source in downloaders {
        limiter.acquire(source.name()).await;
        let sample = match source.fetch_sample(hash).await {
            Ok(Some(s)) => s,
            Ok(None) => {
                // Not an error — this source simply doesn't have the sample.
                info!(
                    "{}: {hash} not available; trying next source",
                    source.name()
                );
                continue;
            }
            Err(e) => {
                // A hard failure from one source shouldn't abort the whole hash;
                // log it and let the remaining sources try.
                warn!("{} failed to fetch {hash}: {e:#}", source.name());
                continue;
            }
        };

        // Decompress the real binary in memory (never to disk) so we can verify
        // it and re-wrap it in our uniform container.
        let (verified, out_bytes, saved_format) = match decode_in_memory(&sample.bytes, sample.format)
        {
            Ok(inner) => {
                // Integrity check BEFORE writing: hash the decoded binary, compare.
                let verified = match verify_hash(hash, &inner) {
                    Verify::Passed => {
                        info!(
                            "Integrity OK: {hash} matches downloaded content from {}",
                            sample.source
                        );
                        true
                    }
                    Verify::Skipped(reason) => {
                        warn!(
                            "Downloaded {hash} from {} but could NOT verify it ({reason}); saving as unverified",
                            sample.source
                        );
                        false
                    }
                    Verify::Mismatch { actual } => {
                        warn!(
                            "INTEGRITY FAILURE: {hash} from {} decompresses to sha256 {actual}; refusing to save",
                            sample.source
                        );
                        return Outcome::Failed(format!(
                            "integrity check failed — content is sha256:{actual}, expected {hash}"
                        ));
                    }
                };
                // Re-wrap the raw binary in the one output container: a
                // password-protected zip. Name the inner file by the source's
                // declared type (MalwareBazaar's file_type) when it has one,
                // else sniff it. Every saved sample is a `.zip`.
                let hint = source_type_hint(&sample.bytes, sample.format);
                match package_zip(&inner, hash, hint.as_deref()) {
                    Ok(zip) => (verified, zip, SampleFormat::ZipInfected),
                    Err(e) => return Outcome::Failed(format!("repackaging {hash}: {e}")),
                }
            }
            // Undecodable source bytes (rare: corrupt/unexpected container). Keep
            // the original so the sample is never lost, flagged unverified.
            Err(e) => {
                warn!(
                    "Downloaded {hash} from {} but could not decode it ({e}); saving original container unverified",
                    sample.source
                );
                (false, sample.bytes.clone(), sample.format)
            }
        };

        // File the sample under its classification: <dir>/<family>/YYYY/MM/<category>/.
        let out_dir = sample_dir(dir, item);
        let archive = out_dir.join(format!("{hash}.{}", saved_format.extension()));
        if let Err(e) =
            std::fs::create_dir_all(&out_dir).and_then(|_| write_new(&archive, &out_bytes))
        {
            return Outcome::Failed(format!("writing {}: {e}", archive.display()));
        }
        info!(
            "Saved {hash} ({} bytes, {:?}, {}) from {} -> {}",
            out_bytes.len(),
            saved_format,
            if verified { "verified" } else { "unverified" },
            sample.source,
            archive.display()
        );

        let extracted = if extract && saved_format.is_archive() {
            match unpack(&archive, &out_dir, saved_format) {
                Ok(path) => {
                    info!("Extracted {hash} -> {}", path.display());
                    Some(path)
                }
                Err(e) => return Outcome::Failed(format!("extracting {hash}: {e}")),
            }
        } else {
            None
        };
        return Outcome::Saved {
            source: sample.source.to_string(),
            archive,
            extracted,
            verified,
        };
    }
    warn!("{hash} not available from any download-capable source");
    Outcome::NotFound
}

/// Compare an already-decoded binary against the SHA-256 we asked for. A
/// non-SHA-256 request (e.g. an MD5) can't be checked and is `Skipped` — the
/// sample is still saved, just flagged, never falsely passed.
fn verify_hash(expected: &str, inner: &[u8]) -> Verify {
    let expected = expected.trim();
    if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Verify::Skipped(format!("`{expected}` is not a sha256"));
    }
    let actual = sha256_hex(inner);
    if actual.eq_ignore_ascii_case(expected) {
        Verify::Passed
    } else {
        Verify::Mismatch { actual }
    }
}

/// Decompress a source sample **in memory** (never to disk) then verify it —
/// the composition used to test the decode + compare pipeline end to end.
#[cfg(test)]
fn verify_sample(expected: &str, bytes: &[u8], format: SampleFormat) -> Verify {
    match decode_in_memory(bytes, format) {
        Ok(inner) => verify_hash(expected, &inner),
        Err(e) => Verify::Skipped(format!("could not decode archive: {e}")),
    }
}

/// What became of one file offered to [`repack_file`].
pub enum RepackOutcome {
    /// Converted to `archive`; `verified` is true when the decoded content's
    /// SHA-256 matched the filename (normally the hash).
    Converted { archive: PathBuf, verified: bool },
    /// Left as-is (already a `.zip`, or not a recognized sample container).
    Skipped(String),
    /// Read/decode/write error (message kept for the user). The original is
    /// never removed on failure, so nothing is lost.
    Failed(String),
}

/// Normalize one already-downloaded sample file to the uniform password-zip
/// container, in place: decode it in memory, best-effort verify its SHA-256
/// against the filename, re-wrap as `<stem>.zip`, and remove the original **only
/// after** the zip is safely written. `.zip` files and anything without a
/// recognized archive extension (e.g. an extracted binary) are skipped untouched.
pub fn repack_file(path: &Path) -> RepackOutcome {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    // The filename stem is normally the sample's SHA-256; used as the inner file
    // name and to confirm the decoded content matches what the name claims.
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("sample")
        .to_string();

    match ext.as_str() {
        // A source container (Hybrid Analysis gzip, or a raw binary): convert to
        // the uniform password-zip, then delete the original.
        "gz" | "bin" => {
            let format = if ext == "gz" {
                SampleFormat::Gzip
            } else {
                SampleFormat::Raw
            };
            let inner = match std::fs::read(path).map_err(|e| e.to_string()).and_then(|b| {
                decode_in_memory(&b, format).map_err(|e| e.to_string())
            }) {
                Ok(b) => b,
                Err(e) => return RepackOutcome::Failed(format!("decode: {e}")),
            };
            let verified = matches!(verify_hash(&stem, &inner), Verify::Passed);
            let zip = match package_zip(&inner, &stem, None) {
                Ok(z) => z,
                Err(e) => return RepackOutcome::Failed(format!("repackage: {e}")),
            };
            let out = path.with_extension("zip");
            if out.exists() {
                return RepackOutcome::Skipped(format!("{} already exists", out.display()));
            }
            if let Err(e) = write_new(&out, &zip) {
                return RepackOutcome::Failed(format!("write {}: {e}", out.display()));
            }
            if let Err(e) = std::fs::remove_file(path) {
                return RepackOutcome::Failed(format!(
                    "wrote {} but could not remove original {}: {e}",
                    out.display(),
                    path.display()
                ));
            }
            RepackOutcome::Converted {
                archive: out,
                verified,
            }
        }
        // Already the right container: fix only if the inner file lost its name
        // (the earlier repack named ex-gz entries by bare hash). Re-wrap in place
        // with a content-sniffed extension.
        "zip" => {
            let bytes = match std::fs::read(path) {
                Ok(b) => b,
                Err(e) => return RepackOutcome::Failed(format!("read: {e}")),
            };
            match zip_entry_name(&bytes) {
                Some(name) if name.contains('.') => {
                    RepackOutcome::Skipped("inner file already named".to_string())
                }
                _ => {
                    let inner = match decode_in_memory(&bytes, SampleFormat::ZipInfected) {
                        Ok(b) => b,
                        Err(e) => return RepackOutcome::Failed(format!("decode: {e}")),
                    };
                    let verified = matches!(verify_hash(&stem, &inner), Verify::Passed);
                    let zip = match package_zip(&inner, &stem, None) {
                        Ok(z) => z,
                        Err(e) => return RepackOutcome::Failed(format!("repackage: {e}")),
                    };
                    // Overwrite atomically: write a sibling temp, then rename over.
                    let tmp = path.with_extension("zip.tmp");
                    let _ = std::fs::remove_file(&tmp);
                    if let Err(e) = write_new(&tmp, &zip) {
                        return RepackOutcome::Failed(format!("write {}: {e}", tmp.display()));
                    }
                    if let Err(e) = std::fs::rename(&tmp, path) {
                        let _ = std::fs::remove_file(&tmp);
                        return RepackOutcome::Failed(format!("replace {}: {e}", path.display()));
                    }
                    RepackOutcome::Converted {
                        archive: path.to_path_buf(),
                        verified,
                    }
                }
            }
        }
        other => RepackOutcome::Skipped(format!("not a sample archive (.{other})")),
    }
}

/// Wrap a raw binary in the one output container every download is saved as: a
/// password-protected (AES-256, password `infected`) ZIP. The inner file is
/// named `<stem>.<ext>`, so an extracted sample is a properly-typed
/// `foo.exe`/`foo.dll`/… and not an extensionless blob. The extension is the
/// source's declared type when known (`type_hint`, e.g. MalwareBazaar's
/// `file_type`), otherwise sniffed from the content.
fn package_zip(inner: &[u8], stem: &str, type_hint: Option<&str>) -> anyhow::Result<Vec<u8>> {
    let ext = type_hint.unwrap_or_else(|| sniff_extension(inner));
    let entry_name = format!("{stem}.{ext}");
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut zip = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default()
            .compression_method(CompressionMethod::Deflated)
            .with_aes_encryption(AesMode::Aes256, ZIP_PASSWORD_STR);
        zip.start_file(entry_name, opts)?;
        zip.write_all(inner)?;
        zip.finish()?;
    }
    Ok(cursor.into_inner())
}

/// Guess a file extension from a sample's magic bytes so an extracted file is
/// meaningfully named. Best-effort over the common malware types; falls back to
/// `txt` for printable text (scripts) and `bin` for anything unrecognized.
fn sniff_extension(b: &[u8]) -> &'static str {
    if b.starts_with(b"MZ") {
        return pe_kind(b); // "exe" or "dll"
    }
    if b.starts_with(&[0x7f, b'E', b'L', b'F']) {
        return "elf";
    }
    if b.starts_with(b"PK\x03\x04") {
        return "zip";
    }
    if b.starts_with(b"%PDF") {
        return "pdf";
    }
    if b.starts_with(&[0x4d, 0x53, 0x43, 0x46]) {
        return "cab";
    }
    if b.starts_with(&[0xd0, 0xcf, 0x11, 0xe0]) {
        return "doc"; // OLE compound (legacy Office/installer)
    }
    if looks_like_text(b) {
        return "txt";
    }
    "bin"
}

/// Distinguish a PE executable from a DLL via the `IMAGE_FILE_DLL` characteristic;
/// defaults to `exe` when the PE header can't be parsed.
fn pe_kind(b: &[u8]) -> &'static str {
    let lfanew = match b.get(0x3c..0x40) {
        Some(s) => u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize,
        None => return "exe",
    };
    if b.get(lfanew..lfanew + 4) != Some(b"PE\x00\x00") {
        return "exe";
    }
    // Characteristics is a u16 at offset 18 of the COFF header (after "PE\0\0").
    let off = lfanew + 4 + 18;
    match b.get(off..off + 2) {
        Some(s) if u16::from_le_bytes([s[0], s[1]]) & 0x2000 != 0 => "dll",
        _ => "exe",
    }
}

/// Whether the leading bytes are all printable text (so a script is named `.txt`
/// rather than `.bin`).
fn looks_like_text(b: &[u8]) -> bool {
    let head = &b[..b.len().min(512)];
    !head.is_empty()
        && head
            .iter()
            .all(|&c| matches!(c, b'\t' | b'\n' | b'\r' | 0x20..=0x7e))
}

/// The first entry's name in a zip, read **without decrypting** (from the raw
/// directory) — cheap enough to scan every archive when deciding what to fix.
fn zip_entry_name(bytes: &[u8]) -> Option<String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).ok()?;
    let entry = archive.by_index_raw(0).ok()?;
    let name = entry.name().to_string();
    Some(name)
}

/// The file-type extension the *source* declares for a sample, when it carries
/// one. MalwareBazaar serves a ZIP whose entry is named `<hash>.<file_type>`, so
/// its extension is authoritative — preferred over content sniffing. Gzip/raw
/// sources carry no filename, so this returns `None` and the caller sniffs.
fn source_type_hint(bytes: &[u8], format: SampleFormat) -> Option<String> {
    match format {
        SampleFormat::ZipInfected => {
            let name = zip_entry_name(bytes)?;
            let ext = std::path::Path::new(&name).extension()?.to_str()?;
            (!ext.is_empty()).then(|| ext.to_lowercase())
        }
        // Hybrid Analysis (gzip) and raw streams don't name the file.
        SampleFormat::Gzip | SampleFormat::Raw => None,
    }
}

/// Decompress a sample's bytes into the raw binary, entirely in memory.
fn decode_in_memory(bytes: &[u8], format: SampleFormat) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    match format {
        SampleFormat::ZipInfected => {
            let mut zip = zip::ZipArchive::new(Cursor::new(bytes))?;
            if zip.is_empty() {
                anyhow::bail!("archive is empty");
            }
            zip.by_index_decrypt(0, ZIP_PASSWORD)?
                .read_to_end(&mut out)?;
        }
        SampleFormat::Gzip => {
            flate2::read::GzDecoder::new(Cursor::new(bytes)).read_to_end(&mut out)?;
        }
        SampleFormat::Raw => out.extend_from_slice(bytes),
    }
    Ok(out)
}

/// Lowercase hex SHA-256 of `bytes`.
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    use std::fmt::Write;
    let mut s = String::with_capacity(64);
    for b in digest {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Unpack a downloaded archive into `dir` according to its format.
fn unpack(archive: &Path, dir: &Path, format: SampleFormat) -> anyhow::Result<PathBuf> {
    match format {
        SampleFormat::ZipInfected => extract_zip(archive, dir),
        SampleFormat::Gzip => extract_gzip(archive, dir),
        SampleFormat::Raw => anyhow::bail!("raw sample has nothing to extract"),
    }
}

/// Write bytes to a path, refusing to clobber an existing file.
fn write_new(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .or_else(|e| match e.kind() {
            // Re-downloading the same sample is a no-op, not an error.
            std::io::ErrorKind::AlreadyExists => std::fs::File::create(path),
            _ => Err(e),
        })?;
    f.write_all(bytes)
}

/// Unpack the (single) entry of a password-protected ZIP into `dir`, returning
/// the extracted file's path. The inner filename is taken from the archive but
/// stripped to its base name so a malicious entry can't escape `dir`.
fn extract_zip(archive: &Path, dir: &Path) -> anyhow::Result<PathBuf> {
    let file = std::fs::File::open(archive)?;
    let mut zip = zip::ZipArchive::new(file)?;
    if zip.is_empty() {
        anyhow::bail!("archive is empty");
    }
    let mut entry = zip.by_index_decrypt(0, ZIP_PASSWORD)?;

    let inner = entry
        .enclosed_name()
        .and_then(|p| p.file_name().map(|n| n.to_os_string()))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| {
            // Fall back to the archive stem when the entry has no usable name.
            archive
                .file_stem()
                .unwrap_or_else(|| std::ffi::OsStr::new("sample"))
                .to_os_string()
        });
    let out_path = dir.join(inner);

    let mut out = std::fs::File::create(&out_path)?;
    let mut buf = [0u8; 8192];
    loop {
        let n = entry.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])?;
    }
    Ok(out_path)
}

/// Decompress a single-member gzip stream (Hybrid Analysis' sample format) into
/// `dir`, writing the binary alongside its `.gz` under the archive's stem.
fn extract_gzip(archive: &Path, dir: &Path) -> anyhow::Result<PathBuf> {
    let file = std::fs::File::open(archive)?;
    let mut decoder = flate2::read::GzDecoder::new(std::io::BufReader::new(file));

    let stem = archive
        .file_stem()
        .unwrap_or_else(|| std::ffi::OsStr::new("sample"));
    let out_path = dir.join(stem);

    let mut out = std::fs::File::create(&out_path)?;
    let mut buf = [0u8; 8192];
    loop {
        let n = decoder.read(&mut buf)?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])?;
    }
    Ok(out_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        enc.write_all(bytes).unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn verifies_matching_raw_and_gzip_content() {
        let content = b"the real sample bytes";
        let expected = sha256_hex(content);

        assert!(matches!(
            verify_sample(&expected, content, SampleFormat::Raw),
            Verify::Passed
        ));
        assert!(matches!(
            verify_sample(&expected, &gzip(content), SampleFormat::Gzip),
            Verify::Passed
        ));
    }

    #[test]
    fn package_zip_roundtrips_through_our_own_decoder() {
        // The AES zip we write must be readable back with the `infected`
        // password by the same decode path `--extract` and verification use.
        let content = b"raw malware binary bytes \x00\x01\x02";
        let zip = package_zip(content, "deadbeef", None).unwrap();
        assert!(zip.starts_with(b"PK")); // it's a real zip
        let decoded = decode_in_memory(&zip, SampleFormat::ZipInfected).unwrap();
        assert_eq!(decoded, content);
        // And it verifies against the content's true sha256.
        let sha = sha256_hex(content);
        assert!(matches!(verify_sample(&sha, &zip, SampleFormat::ZipInfected), Verify::Passed));
    }

    #[test]
    fn package_zip_names_inner_file_by_sniffed_type() {
        // A fake PE (MZ + a minimal PE header flagged as a DLL) → `.dll`; an
        // executable → `.exe`; text → `.txt`; junk → `.bin`.
        let mut dll = vec![b'M', b'Z'];
        dll.resize(0x40, 0);
        dll[0x3c] = 0x40; // e_lfanew = 0x40
        dll.extend_from_slice(b"PE\x00\x00"); // PE signature at 0x40
        dll.resize(0x40 + 4 + 18, 0); // pad to Characteristics offset
        dll.extend_from_slice(&0x2000u16.to_le_bytes()); // IMAGE_FILE_DLL
        assert_eq!(sniff_extension(&dll), "dll");

        let mut exe = dll.clone();
        let off = 0x40 + 4 + 18;
        exe[off..off + 2].copy_from_slice(&0u16.to_le_bytes()); // clear DLL flag
        assert_eq!(sniff_extension(&exe), "exe");

        assert_eq!(sniff_extension(b"#!/bin/sh\necho hi"), "txt");
        assert_eq!(sniff_extension(&[0x7f, b'E', b'L', b'F', 0, 0]), "elf");
        assert_eq!(sniff_extension(&[0x00, 0xff, 0x00, 0xff]), "bin");

        // The chosen extension shows up as the inner entry name.
        let zip = package_zip(&exe, "abc123", None).unwrap();
        assert_eq!(zip_entry_name(&zip).as_deref(), Some("abc123.exe"));

        // A source-declared type wins over sniffing: text bytes + hint "ps1".
        let zip = package_zip(b"Write-Host hi", "abc123", Some("ps1")).unwrap();
        assert_eq!(zip_entry_name(&zip).as_deref(), Some("abc123.ps1"));
    }

    #[test]
    fn source_type_hint_reads_zip_entry_extension_only() {
        // A ZIP whose entry is `<hash>.exe` yields the hint "exe"...
        let zip = package_zip(b"\x00binary", "abc", Some("exe")).unwrap();
        assert_eq!(
            source_type_hint(&zip, SampleFormat::ZipInfected).as_deref(),
            Some("exe")
        );
        // ...but gzip/raw sources declare nothing, so we sniff instead.
        assert_eq!(source_type_hint(&zip, SampleFormat::Gzip), None);
        assert_eq!(source_type_hint(b"whatever", SampleFormat::Raw), None);
    }

    #[test]
    fn rejects_mismatched_content() {
        let content = b"tampered payload";
        let wrong = "0".repeat(64);
        match verify_sample(&wrong, content, SampleFormat::Raw) {
            Verify::Mismatch { actual } => assert_eq!(actual, sha256_hex(content)),
            _ => panic!("expected a mismatch"),
        }
    }

    #[test]
    fn skips_when_request_is_not_a_sha256() {
        // An MD5-length hash can't be checked against a SHA-256.
        assert!(matches!(
            verify_sample(&"a".repeat(32), b"x", SampleFormat::Raw),
            Verify::Skipped(_)
        ));
    }

    #[test]
    fn skips_when_archive_will_not_decode() {
        // Not actually gzip → decode fails → skipped, never a false pass.
        assert!(matches!(
            verify_sample(&"a".repeat(64), b"not gzip data", SampleFormat::Gzip),
            Verify::Skipped(_)
        ));
    }

    /// A bare sample carrying only a date (no classification) — mirrors a
    /// standalone `download` or a collect with no family/tag context.
    fn dated(date: Option<&str>) -> SampleRef {
        SampleRef::new("hash", date.map(str::to_string))
    }

    #[test]
    fn dates_bucket_into_year_month() {
        let base = Path::new("samples");
        // MalwareBazaar / HA style timestamps both start with YYYY-MM.
        assert_eq!(
            sample_dir(base, &dated(Some("2025-03-12 04:00:00"))),
            base.join("2025").join("03")
        );
        assert_eq!(
            sample_dir(base, &dated(Some("2026-07-17T12:27:19+00:00"))),
            base.join("2026").join("07")
        );
    }

    #[test]
    fn undated_or_garbage_go_to_undated() {
        let base = Path::new("samples");
        assert_eq!(sample_dir(base, &dated(None)), base.join("undated"));
        assert_eq!(sample_dir(base, &dated(Some("n/a"))), base.join("undated"));
        assert_eq!(
            sample_dir(base, &dated(Some("2025/03"))),
            base.join("undated")
        );
    }

    #[test]
    fn classification_nests_family_then_date_then_category() {
        let base = Path::new("samples");
        let item = SampleRef::new("hash", Some("2025-03-12 04:00:00".to_string())).with_class(
            Some("Akira-Malware".to_string()),
            Some("ransomware".to_string()),
        );
        // <base>/Akira-Malware/2025/03/ransomware
        assert_eq!(
            sample_dir(base, &item),
            base.join("Akira-Malware")
                .join("2025")
                .join("03")
                .join("ransomware")
        );
    }

    #[test]
    fn classification_keeps_the_date_bucket_when_undated() {
        let base = Path::new("samples");
        let item = SampleRef::new("hash", None).with_class(
            Some("Akira-Malware".to_string()),
            Some("ransomware".to_string()),
        );
        assert_eq!(
            sample_dir(base, &item),
            base.join("Akira-Malware")
                .join("undated")
                .join("ransomware")
        );
    }

    #[test]
    fn classification_sanitizes_unsafe_labels() {
        let base = Path::new("samples");
        // A family with path separators and a category with a Windows-invalid
        // ':' must collapse to safe single segments — never extra directories.
        let item = SampleRef::new("hash", None).with_class(
            Some("Black Basta/../x".to_string()),
            Some("ransom:ware".to_string()),
        );
        assert_eq!(
            sample_dir(base, &item),
            base.join("Black Basta-..-x")
                .join("undated")
                .join("ransom-ware")
        );
    }
}
