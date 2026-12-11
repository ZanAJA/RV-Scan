use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// One quarantined file. The actual file lives at `quarantine_dir/{id}.bin`,
/// and this struct is serialized as `quarantine_dir/{id}.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: PathBuf,
    pub signature_name: String,
    pub sha256: String,
    pub size_bytes: u64,
    /// ISO-8601 UTC timestamp.
    pub quarantined_at: String,
}

pub struct Quarantine {
    dir: PathBuf,
}

impl Quarantine {
    /// Open or create the quarantine in the OS-appropriate data dir.
    pub fn new() -> std::io::Result<Self> {
        let base = dirs::data_local_dir()
            .or_else(dirs::data_dir)
            .ok_or_else(|| std::io::Error::other("no data dir"))?;
        let dir = base.join("rvscan").join("quarantine");
        fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    #[allow(dead_code)]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Move `source` into quarantine. Returns the new entry.
    pub fn isolate(
        &self,
        source: &Path,
        signature_name: &str,
        sha256: &str,
    ) -> std::io::Result<QuarantineEntry> {
        let id = format!(
            "{}-{}",
            chrono::Utc::now().format("%Y%m%d%H%M%S"),
            &sha256.chars().take(8).collect::<String>()
        );

        let metadata = fs::metadata(source)?;
        let size_bytes = metadata.len();

        let dest = self.dir.join(format!("{id}.bin"));

        // Try rename first (fast, atomic on same filesystem). If it crosses
        // filesystems, fall back to copy + remove.
        if fs::rename(source, &dest).is_err() {
            fs::copy(source, &dest)?;
            // If we can't remove the original, undo our copy and report.
            if let Err(e) = fs::remove_file(source) {
                let _ = fs::remove_file(&dest);
                return Err(e);
            }
        }

        // Make the quarantined file read-only so it can't be executed
        // accidentally. (Doesn't stop a determined user, just nudges.)
        if let Ok(mut perms) = fs::metadata(&dest).map(|m| m.permissions()) {
            perms.set_readonly(true);
            let _ = fs::set_permissions(&dest, perms);
        }

        let entry = QuarantineEntry {
            id: id.clone(),
            original_path: source.to_path_buf(),
            signature_name: signature_name.to_string(),
            sha256: sha256.to_string(),
            size_bytes,
            quarantined_at: chrono::Utc::now().to_rfc3339(),
        };

        let manifest_path = self.dir.join(format!("{id}.json"));
        let json = serde_json::to_string_pretty(&entry)
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        fs::write(&manifest_path, json)?;

        Ok(entry)
    }

    /// Read all manifest files and return the entries, newest first.
    pub fn list(&self) -> Vec<QuarantineEntry> {
        let Ok(read) = fs::read_dir(&self.dir) else {
            return Vec::new();
        };

        let mut entries: Vec<QuarantineEntry> = read
            .filter_map(|r| r.ok())
            .filter(|e| e.path().extension().is_some_and(|ext| ext == "json"))
            .filter_map(|e| fs::read_to_string(e.path()).ok())
            .filter_map(|s| serde_json::from_str::<QuarantineEntry>(&s).ok())
            .collect();

        entries.sort_by(|a, b| b.quarantined_at.cmp(&a.quarantined_at));
        entries
    }

    /// Move a quarantined file back to its original location.
    pub fn restore(&self, id: &str) -> std::io::Result<()> {
        let manifest_path = self.dir.join(format!("{id}.json"));
        let blob_path = self.dir.join(format!("{id}.bin"));

        let manifest = fs::read_to_string(&manifest_path)?;
        let entry: QuarantineEntry = serde_json::from_str(&manifest)
            .map_err(|e| std::io::Error::other(e.to_string()))?;

        // Restore writability before moving.
        if let Ok(mut perms) = fs::metadata(&blob_path).map(|m| m.permissions()) {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(&blob_path, perms);
        }

        // Make sure the destination directory exists.
        if let Some(parent) = entry.original_path.parent() {
            fs::create_dir_all(parent)?;
        }

        if fs::rename(&blob_path, &entry.original_path).is_err() {
            fs::copy(&blob_path, &entry.original_path)?;
            fs::remove_file(&blob_path)?;
        }

        let _ = fs::remove_file(&manifest_path);
        Ok(())
    }

    /// Permanently delete a quarantined file and its manifest.
    pub fn delete(&self, id: &str) -> std::io::Result<()> {
        let manifest_path = self.dir.join(format!("{id}.json"));
        let blob_path = self.dir.join(format!("{id}.bin"));

        if let Ok(mut perms) = fs::metadata(&blob_path).map(|m| m.permissions()) {
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(&blob_path, perms);
        }

        let _ = fs::remove_file(&blob_path);
        let _ = fs::remove_file(&manifest_path);
        Ok(())
    }
}