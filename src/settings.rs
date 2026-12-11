use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Show the animated background canvas (grid + scan line + particles).
    /// Disable on low-end machines for better performance.
    pub animated_bg: bool,
    /// Show a confirmation modal before delete-from-quarantine.
    pub confirm_delete: bool,
    /// Show a confirmation modal before quarantining a threat.
    pub confirm_quarantine: bool,
    /// Maximum file size to hash, in MB. Files above this are skipped.
    pub max_hash_mb: u64,
    /// Maximum file size to YARA-scan, in MB.
    pub max_yara_mb: u64,
    /// Glob-style patterns of paths to skip during scan. e.g. "node_modules", ".git".
    pub exclude_patterns: Vec<String>,
    /// Show toast notifications when scans finish.
    pub toast_notifications: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            animated_bg: true,
            confirm_delete: true,
            confirm_quarantine: false,
            max_hash_mb: 200,
            max_yara_mb: 50,
            exclude_patterns: vec![
                "node_modules".to_string(),
                ".git".to_string(),
                "target".to_string(),
                ".cache".to_string(),
            ],
            toast_notifications: true,
        }
    }
}

impl Settings {
    pub fn load() -> Self {
        let path = settings_path();
        std::fs::read_to_string(&path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self) -> std::io::Result<()> {
        let path = settings_path();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        std::fs::write(&path, json)
    }

    /// Returns true if any segment of `path` matches an exclude pattern.
    /// We do simple substring matching — not full glob — for predictability.
    pub fn is_excluded(&self, path: &std::path::Path) -> bool {
        let s = path.to_string_lossy();
        self.exclude_patterns.iter().any(|pat| {
            // Match path components, not arbitrary substrings.
            // "node_modules" matches "/foo/node_modules/bar" but not "node_modules_old".
            s.split(['/', '\\'])
                .any(|seg| seg == pat.as_str())
        })
    }
}

fn settings_path() -> PathBuf {
    let base = dirs::data_local_dir()
        .or_else(dirs::data_dir)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("rvscan").join("settings.json")
}