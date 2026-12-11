use crate::settings::Settings;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use walkdir::WalkDir;

// ============================================================================
// PUBLIC TYPES
// ============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn from_meta_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "high" | "critical" => Severity::High,
            "medium" | "med" | "moderate" => Severity::Medium,
            _ => Severity::Low,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub path: PathBuf,
    pub sha256: String,
    pub signature_name: String,
    pub severity: Severity,
}

#[derive(Debug, Clone)]
pub enum ScanEvent {
    /// Initial walk is in progress; we don't know `total` yet.
    Indexing { discovered: usize },
    /// File-by-file progress update.
    Progress {
        current: usize,
        total: usize,
        current_file: PathBuf,
    },
    /// A threat was just detected.
    Threat(ScanResult),
    /// Scan is finished (either naturally or via cancellation).
    Finished { files_scanned: usize, cancelled: bool },
}

/// Information about loaded signature/rule files — for the Update view.
#[derive(Debug, Clone, Default)]
pub struct DefinitionInfo {
    pub signatures_path: Option<PathBuf>,
    pub signatures_count: usize,
    pub heuristic_strings: usize,
    pub yara_path: Option<PathBuf>,
    pub yara_loaded: bool,
}

// ============================================================================
// CONFIG
// ============================================================================

const MAX_HEURISTIC_FILE_SIZE: u64 = 5 * 1024 * 1024; // 5 MB (always small)
const PROGRESS_THROTTLE: Duration = Duration::from_millis(50);
/// We check the cancel flag every N bytes during long file reads.
const CANCEL_CHECK_BYTES: u64 = 1 * 1024 * 1024; // ~1 MB

#[derive(Debug, Deserialize, Serialize, Default)]
struct SignatureDb {
    signatures: HashMap<String, String>,
    suspicious_strings: Vec<String>,
}

// ============================================================================
// ENTRY POINT — call this from a blocking task
// ============================================================================

/// Walk `target`, scan each file, and stream events out. Designed to be called
/// inside `tokio::task::spawn_blocking`. All channel sends are blocking.
pub fn scan_with_events(
    target: &Path,
    cancel: Arc<AtomicBool>,
    events: mpsc::Sender<ScanEvent>,
    settings: Settings,
) {
    let db = load_signatures();
    let yara_rules = load_yara_rules();

    // Pass 1: enumerate files (so we can report a real total).
    let files = collect_files(target, &cancel, &events, &settings);

    if cancel.load(Ordering::Relaxed) {
        let _ = events.blocking_send(ScanEvent::Finished {
            files_scanned: 0,
            cancelled: true,
        });
        return;
    }

    let total = files.len();
    let mut last_progress = Instant::now() - Duration::from_secs(1);
    let mut files_scanned = 0;

    let max_hash_bytes = settings.max_hash_mb * 1024 * 1024;
    let max_yara_bytes = settings.max_yara_mb * 1024 * 1024;

    // Pass 2: scan.
    for (i, path) in files.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            let _ = events.blocking_send(ScanEvent::Finished {
                files_scanned,
                cancelled: true,
            });
            return;
        }

        // Throttle progress events. Always emit the first and last.
        let force = i == 0 || i + 1 == total;
        if force || last_progress.elapsed() >= PROGRESS_THROTTLE {
            let _ = events.blocking_send(ScanEvent::Progress {
                current: i + 1,
                total,
                current_file: path.clone(),
            });
            last_progress = Instant::now();
        }

        files_scanned += 1;

        if let Some(threat) = scan_file(
            path,
            &db,
            yara_rules.as_ref(),
            max_hash_bytes,
            max_yara_bytes,
            &cancel,
        ) {
            let _ = events.blocking_send(ScanEvent::Threat(threat));
        }
    }

    let _ = events.blocking_send(ScanEvent::Finished {
        files_scanned,
        cancelled: false,
    });
}

// ============================================================================
// FILE ENUMERATION
// ============================================================================

fn collect_files(
    target: &Path,
    cancel: &Arc<AtomicBool>,
    events: &mpsc::Sender<ScanEvent>,
    settings: &Settings,
) -> Vec<PathBuf> {
    if target.is_file() {
        return vec![target.to_path_buf()];
    }

    let mut out = Vec::new();
    let mut last_indexing = Instant::now() - Duration::from_secs(1);

    let walker = WalkDir::new(target).follow_links(false).into_iter();
    let walker = walker.filter_entry(|e| {
        // Skip excluded directories early. Files passing through here will be
        // re-checked below for the file case.
        !settings.is_excluded(e.path())
    });

    for entry in walker {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let Ok(e) = entry else { continue };
        if e.file_type().is_file() {
            out.push(e.into_path());
            if last_indexing.elapsed() >= PROGRESS_THROTTLE {
                let _ = events.blocking_send(ScanEvent::Indexing {
                    discovered: out.len(),
                });
                last_indexing = Instant::now();
            }
        }
    }
    out
}

// ============================================================================
// PER-FILE SCANNING
// ============================================================================

fn scan_file(
    path: &Path,
    db: &SignatureDb,
    yara_rules: Option<&yara_x::Rules>,
    max_hash_bytes: u64,
    max_yara_bytes: u64,
    cancel: &Arc<AtomicBool>,
) -> Option<ScanResult> {
    let metadata = std::fs::metadata(path).ok()?;
    let size = metadata.len();
    if size == 0 {
        return None;
    }

    // 1. Hash-based detection.
    let hash = if size <= max_hash_bytes {
        sha256_of_file(path, cancel).ok()
    } else {
        None
    };

    if let Some(h) = &hash {
        if let Some(name) = db.signatures.get(h) {
            // Hash matches are exact matches against known-bad files — high.
            return Some(ScanResult {
                path: path.to_path_buf(),
                sha256: h.clone(),
                signature_name: name.clone(),
                severity: Severity::High,
            });
        }
    }

    // We need the file bytes for both heuristic and YARA. Read once.
    let read_limit = max_yara_bytes.max(MAX_HEURISTIC_FILE_SIZE);
    let bytes = if size <= read_limit {
        std::fs::read(path).ok()
    } else {
        None
    };

    let Some(bytes) = bytes else { return None };

    // 2. Heuristic byte-pattern matching (small files).
    if size <= MAX_HEURISTIC_FILE_SIZE {
        for pattern in &db.suspicious_strings {
            let pat = pattern.as_bytes();
            if !pat.is_empty() && bytes.windows(pat.len()).any(|w| w == pat) {
                return Some(ScanResult {
                    path: path.to_path_buf(),
                    sha256: hash.unwrap_or_default(),
                    signature_name: format!("Heuristic.SuspiciousString:{}", truncate(pattern, 40)),
                    severity: Severity::Medium,
                });
            }
        }
    }

    // 3. YARA rules.
    if let Some(rules) = yara_rules {
        if size <= max_yara_bytes {
            let mut scanner = yara_x::Scanner::new(rules);
            if let Ok(results) = scanner.scan(&bytes) {
                if let Some(rule) = results.matching_rules().next() {
                    // Pull severity from rule meta if the rule defines it.
                    let severity = rule_severity(&rule);
                    return Some(ScanResult {
                        path: path.to_path_buf(),
                        sha256: hash.unwrap_or_default(),
                        signature_name: format!("YARA:{}", rule.identifier()),
                        severity,
                    });
                }
            }
        }
    }

    None
}

fn sha256_of_file(path: &Path, cancel: &Arc<AtomicBool>) -> std::io::Result<String> {
    let f = File::open(path)?;
    let mut reader = BufReader::new(f);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut bytes_since_check: u64 = 0;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        // Mid-file cancellation — important for huge files.
        bytes_since_check += n as u64;
        if bytes_since_check >= CANCEL_CHECK_BYTES {
            if cancel.load(Ordering::Relaxed) {
                return Err(std::io::Error::other("cancelled"));
            }
            bytes_since_check = 0;
        }
    }
    Ok(hex::encode(hasher.finalize()))
}

// ============================================================================
// SIGNATURE / RULE LOADING — pub so the Update view can call it
// ============================================================================

pub fn load_definition_info() -> DefinitionInfo {
    let mut info = DefinitionInfo::default();

    for path in candidate_paths("signatures.json") {
        if let Ok(content) = std::fs::read_to_string(&path) {
            if let Ok(db) = serde_json::from_str::<SignatureDb>(&content) {
                info.signatures_path = Some(path);
                info.signatures_count = db.signatures.len();
                info.heuristic_strings = db.suspicious_strings.len();
                break;
            }
        }
    }

    for path in candidate_paths("rules.yar") {
        if let Ok(content) = std::fs::read_to_string(&path) {
            let mut compiler = yara_x::Compiler::new();
            if compiler.add_source(content.as_str()).is_ok() {
                info.yara_path = Some(path);
                info.yara_loaded = true;
                break;
            }
        }
    }

    info
}

fn load_signatures() -> SignatureDb {
    for path in candidate_paths("signatures.json") {
        if let Ok(content) = std::fs::read_to_string(&path) {
            if let Ok(db) = serde_json::from_str::<SignatureDb>(&content) {
                return db;
            }
        }
    }
    SignatureDb::default()
}

fn load_yara_rules() -> Option<yara_x::Rules> {
    for path in candidate_paths("rules.yar") {
        if let Ok(content) = std::fs::read_to_string(&path) {
            let mut compiler = yara_x::Compiler::new();
            if compiler.add_source(content.as_str()).is_ok() {
                return Some(compiler.build());
            }
        }
    }
    None
}

fn candidate_paths(filename: &str) -> Vec<PathBuf> {
    let mut v = vec![PathBuf::from(filename)];
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            v.push(dir.join(filename));
        }
    }
    v
}

/// Severity for YARA matches. Currently a defensive default — yara-x's
/// metadata API has shifted between point releases. To upgrade later:
/// iterate `rule.metadata()` for "severity" and feed it to
/// `Severity::from_meta_str`. For now, all YARA matches are Medium unless
/// the rule name itself signals high severity.
fn rule_severity(rule: &yara_x::Rule) -> Severity {
    let name = rule.identifier().to_lowercase();
    if name.contains("ransom")
        || name.contains("trojan")
        || name.contains("backdoor")
        || name.contains("rootkit")
        || name.contains("reverse_shell")
    {
        Severity::High
    } else if name.contains("test") || name.contains("eicar") {
        Severity::Low
    } else {
        Severity::Medium
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.len() <= max {
        s.to_string()
    } else {
        format!("{}...", &s[..max])
    }
}