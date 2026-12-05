//! On-demand integrity measurement with an attribute-aware verification cache.
//!
//! The cache keeps one [`MeasurementEntry`] per file. Each row contains the
//! file path, its measurement value, the time it was last verified, and its
//! cache state. A cached value is only returned when the current file
//! attributes still match the attributes recorded with the value.
//!
//! [`IntegrityCache::lookup`] is the cheap cache-hit path: it performs one
//! `lstat` and never reads file contents when the attributes match.
//! [`IntegrityCache::verify`] deliberately hashes the file again and compares
//! the new digest with the cached one. This catches a content change even when
//! the caller deliberately preserves the metadata that the cache observed.
//!
//! An entry becomes unusable when its attributes change, an explicit
//! invalidation is requested, a forced digest verification detects different
//! contents, or the file is deleted. A restored table is always validated
//! against live attributes before it can produce a hit.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::os::linux::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{
    RwLock,
    atomic::{AtomicU64, Ordering},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const HASH_PREFIX: &str = "sha256:";
const READ_BUFFER_SIZE: usize = 64 * 1024;
const MEASUREMENT_ATTEMPTS: usize = 3;

static TEMP_FILE_COUNTER: AtomicU64 = AtomicU64::new(0);

/// File attributes that participate in cache validation.
///
/// The Linux `ctime` is included on purpose. It changes when file contents or
/// metadata are modified, including when a caller restores `mtime` after a
/// write. `atime` is intentionally excluded because a read-only cache hit must
/// not invalidate the entry merely by observing the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileAttributes {
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub nlink: u64,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    pub size: u64,
    pub mtime: i64,
    pub mtime_nsec: i64,
    pub ctime: i64,
    pub ctime_nsec: i64,
    pub blksize: u64,
    pub blocks: u64,
}

impl FileAttributes {
    pub fn from_metadata(metadata: &fs::Metadata) -> Self {
        Self {
            dev: metadata.st_dev(),
            ino: metadata.st_ino(),
            mode: metadata.st_mode(),
            nlink: metadata.st_nlink(),
            uid: metadata.st_uid(),
            gid: metadata.st_gid(),
            rdev: metadata.st_rdev(),
            size: metadata.st_size(),
            mtime: metadata.st_mtime(),
            mtime_nsec: metadata.st_mtime_nsec(),
            ctime: metadata.st_ctime(),
            ctime_nsec: metadata.st_ctime_nsec(),
            blksize: metadata.st_blksize(),
            blocks: metadata.st_blocks(),
        }
    }

    /// Reads attributes without following a final symlink.
    ///
    /// `Ok(None)` means the file no longer exists.
    pub fn read(path: &Path) -> Result<Option<Self>, IntegrityError> {
        match fs::symlink_metadata(path) {
            Ok(metadata) => Ok(Some(Self::from_metadata(&metadata))),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(IntegrityError::ReadAttributes {
                path: path.to_owned(),
                source,
            }),
        }
    }
}

/// A digest produced by the integrity measurement.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MeasurementValue(String);

impl MeasurementValue {
    /// Measures the supplied bytes with SHA-256.
    pub fn sha256(bytes: &[u8]) -> Self {
        Self::from_sha256_digest(&Sha256::digest(bytes))
    }

    fn from_sha256_digest(digest: &[u8]) -> Self {
        let mut value = String::with_capacity(HASH_PREFIX.len() + digest.len() * 2);
        value.push_str(HASH_PREFIX);
        const HEX: &[u8; 16] = b"0123456789abcdef";
        for byte in digest {
            value.push(HEX[(byte >> 4) as usize] as char);
            value.push(HEX[(byte & 0x0f) as usize] as char);
        }
        Self(value)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn algorithm(&self) -> &str {
        self.0
            .split_once(':')
            .map_or("unknown", |(algorithm, _)| algorithm)
    }
}

impl std::fmt::Display for MeasurementValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// State of one row in the measurement cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CacheStatus {
    /// The cached measurement is trusted for the recorded attributes.
    Valid,
    /// The entry was invalidated and must be measured again before it is used.
    Invalidated,
    /// A forced verification found different contents than the cached value.
    ContentChanged,
    /// The file no longer exists.
    Missing,
}

impl std::fmt::Display for CacheStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let status = match self {
            Self::Valid => "valid",
            Self::Invalidated => "invalidated",
            Self::ContentChanged => "content_changed",
            Self::Missing => "missing",
        };
        f.write_str(status)
    }
}

/// One row of the file / measurement / verification-time / cache-state table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeasurementEntry {
    pub file: PathBuf,
    pub measurement: Option<MeasurementValue>,
    pub verified_at: DateTime<Utc>,
    pub cache_status: CacheStatus,
    /// Attributes observed together with the cached measurement.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<FileAttributes>,
}

/// A serializable snapshot of the measurement cache table.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeasurementTable {
    pub entries: Vec<MeasurementEntry>,
}

impl MeasurementTable {
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn get(&self, path: &Path) -> Option<&MeasurementEntry> {
        self.entries.iter().find(|entry| entry.file == path)
    }

    pub fn iter(&self) -> impl Iterator<Item = &MeasurementEntry> {
        self.entries.iter()
    }

    /// Atomically replaces the table on disk.
    ///
    /// Concurrent writers each rename a complete temporary file into place, so
    /// a reader never observes a partially written table.
    pub fn save(&self, path: &Path) -> Result<(), IntegrityError> {
        let parent = path.parent().ok_or_else(|| {
            IntegrityError::InvalidTablePath(path.to_owned(), "path has no parent")
        })?;
        let file_name = path.file_name().ok_or_else(|| {
            IntegrityError::InvalidTablePath(path.to_owned(), "path has no file name")
        })?;

        let json = serde_json::to_vec_pretty(self).map_err(IntegrityError::SerializeTable)?;
        let temp_path = parent.join(format!(
            ".{}.tmp.{}.{}",
            file_name.to_string_lossy(),
            std::process::id(),
            TEMP_FILE_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));

        let write_result = (|| -> Result<(), IntegrityError> {
            let file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&temp_path)
                .map_err(|source| IntegrityError::WriteTable {
                    path: temp_path.clone(),
                    source,
                })?;
            let mut writer = BufWriter::new(file);
            writer
                .write_all(&json)
                .and_then(|_| writer.flush())
                .map_err(|source| IntegrityError::WriteTable {
                    path: temp_path.clone(),
                    source,
                })?;
            fs::rename(&temp_path, path).map_err(|source| IntegrityError::WriteTable {
                path: path.to_owned(),
                source,
            })
        })();

        if write_result.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        write_result
    }

    pub fn load(path: &Path) -> Result<Self, IntegrityError> {
        let file = File::open(path).map_err(|source| IntegrityError::ReadTable {
            path: path.to_owned(),
            source,
        })?;
        let reader = BufReader::new(file);
        serde_json::from_reader(reader).map_err(|source| IntegrityError::ParseTable {
            path: path.to_owned(),
            source,
        })
    }
}

impl std::fmt::Display for MeasurementTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "| File | Measurement | Verified at | Cache status |")?;
        for entry in &self.entries {
            writeln!(
                f,
                "| {} | {} | {} | {} |",
                entry.file.display(),
                entry
                    .measurement
                    .as_ref()
                    .map_or_else(|| "-".to_string(), ToString::to_string),
                entry.verified_at,
                entry.cache_status
            )?;
        }
        Ok(())
    }
}

/// Result of a validation-only cache lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheGet {
    /// The attributes match and the cached value was returned without hashing.
    Hit(MeasurementEntry),
    /// No row exists for this path.
    Miss,
    /// A row exists, but it must not be used until it is measured again.
    Invalidated(MeasurementEntry),
    /// The file no longer exists.
    Missing(MeasurementEntry),
}

impl CacheGet {
    pub fn entry(&self) -> Option<&MeasurementEntry> {
        match self {
            Self::Hit(entry)
            | Self::Invalidated(entry)
            | Self::Missing(entry) => Some(entry),
            Self::Miss => None,
        }
    }

    pub fn is_hit(&self) -> bool {
        matches!(self, Self::Hit(_))
    }
}

/// Result of a forced digest verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationResult {
    pub file: PathBuf,
    /// The digest that was expected. This is normally the cached value.
    pub expected: Option<MeasurementValue>,
    /// The digest that was actually observed.
    pub measured: Option<MeasurementValue>,
    pub matched: bool,
    pub attributes_changed: bool,
    pub cache_status: CacheStatus,
    pub verified_at: DateTime<Utc>,
}

#[derive(Debug, thiserror::Error)]
pub enum IntegrityError {
    #[error("failed to read file attributes for {path:?}")]
    ReadAttributes {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to read file {path:?} while measuring it")]
    ReadFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("file {path:?} changed while it was being measured")]
    UnstableFile { path: PathBuf },
    #[error("unsupported file type at {path:?}; only regular files and symlinks are measured")]
    UnsupportedFileType { path: PathBuf },
    #[error("failed to scan directory {path:?}")]
    ScanDirectory {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("invalid measurement table path {0:?}: {1}")]
    InvalidTablePath(PathBuf, &'static str),
    #[error("failed to serialize measurement table")]
    SerializeTable(#[source] serde_json::Error),
    #[error("failed to write measurement table {path:?}")]
    WriteTable {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to read measurement table {path:?}")]
    ReadTable {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("failed to parse measurement table {path:?}")]
    ParseTable {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },
}

/// Thread-safe, on-demand integrity measurement cache.
#[derive(Debug, Default)]
pub struct IntegrityCache {
    entries: RwLock<HashMap<PathBuf, MeasurementEntry>>,
}

impl IntegrityCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: RwLock::new(HashMap::with_capacity(capacity)),
        }
    }

    /// Restores a persisted table. Entries are still checked against live file
    /// attributes by [`Self::lookup`], so a stale loaded table cannot produce a
    /// cache hit.
    pub fn from_table(table: MeasurementTable) -> Self {
        let entries = table
            .entries
            .into_iter()
            .map(|entry| (entry.file.clone(), entry))
            .collect();
        Self {
            entries: RwLock::new(entries),
        }
    }

    pub fn len(&self) -> usize {
        self.read_entries().len()
    }

    pub fn is_empty(&self) -> bool {
        self.read_entries().is_empty()
    }

    /// Returns a sorted, serializable snapshot of the full table.
    pub fn table(&self) -> MeasurementTable {
        let entries = self.read_entries();
        let mut rows: Vec<_> = entries.values().cloned().collect();
        rows.sort_by(|left, right| left.file.cmp(&right.file));
        MeasurementTable { entries: rows }
    }

    pub fn save(&self, path: &Path) -> Result<(), IntegrityError> {
        self.table().save(path)
    }

    pub fn load(path: &Path) -> Result<Self, IntegrityError> {
        Ok(Self::from_table(MeasurementTable::load(path)?))
    }

    /// Returns a cached row without reading file contents.
    ///
    /// A hit requires a `Valid` row whose recorded attributes equal the
    /// current `lstat` result. Any attribute difference marks the row
    /// `Invalidated` and prevents the old digest from being returned.
    pub fn lookup(&self, path: impl AsRef<Path>) -> Result<CacheGet, IntegrityError> {
        let path = path.as_ref();
        let current_attributes = match FileAttributes::read(path)? {
            Some(attributes) => attributes,
            None => return Ok(CacheGet::Missing(self.mark_missing(path))),
        };

        let cached = {
            let entries = self.read_entries();
            match entries.get(path) {
                Some(entry) => entry.clone(),
                None => return Ok(CacheGet::Miss),
            }
        };

        if cached.cache_status != CacheStatus::Valid || cached.measurement.is_none() {
            return Ok(CacheGet::Invalidated(cached));
        }

        if cached.attributes == Some(current_attributes) {
            return Ok(CacheGet::Hit(cached));
        }

        let outcome = {
            let mut entries = self.write_entries();
            let entry = entries.entry(path.to_owned()).or_insert(cached);
            if entry.attributes != Some(current_attributes) {
                entry.cache_status = CacheStatus::Invalidated;
                entry.verified_at = Utc::now();
            }
            let entry = entry.clone();
            if entry.cache_status == CacheStatus::Valid
                && entry.measurement.is_some()
                && entry.attributes == Some(current_attributes)
            {
                CacheGet::Hit(entry)
            } else {
                CacheGet::Invalidated(entry)
            }
        };
        Ok(outcome)
    }

    /// Returns a valid cached measurement, hashing the file only on a miss or an
    /// invalidation.
    pub fn get_or_measure(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<MeasurementEntry, IntegrityError> {
        let path = path.as_ref();
        match self.lookup(path)? {
            CacheGet::Hit(entry) => Ok(entry),
            CacheGet::Missing(entry) => Ok(entry),
            CacheGet::Miss | CacheGet::Invalidated(_) => self.measure(path),
        }
    }

    /// Alias for [`Self::get_or_measure`].
    pub fn measure_if_needed(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<MeasurementEntry, IntegrityError> {
        self.get_or_measure(path)
    }

    /// Forces a fresh measurement and replaces the cached row.
    pub fn measure(&self, path: impl AsRef<Path>) -> Result<MeasurementEntry, IntegrityError> {
        let path = path.as_ref();
        let Some(measured) = Self::measure_file(path)? else {
            return Ok(self.mark_missing(path));
        };

        let entry = MeasurementEntry {
            file: path.to_owned(),
            measurement: Some(measured.measurement),
            verified_at: Utc::now(),
            cache_status: CacheStatus::Valid,
            attributes: Some(measured.attributes),
        };
        self.write_entries().insert(path.to_owned(), entry.clone());
        Ok(entry)
    }

    /// Alias for [`Self::measure`].
    pub fn remeasure(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<MeasurementEntry, IntegrityError> {
        self.measure(path)
    }

    /// Measures many paths and returns the resulting rows.
    pub fn measure_paths<I, P>(&self, paths: I) -> Result<MeasurementTable, IntegrityError>
    where
        I: IntoIterator<Item = P>,
        P: AsRef<Path>,
    {
        let mut entries = Vec::new();
        for path in paths {
            entries.push(self.measure(path)?);
        }
        Ok(MeasurementTable { entries })
    }

    /// Recursively measures regular files and symlinks below `root` without
    /// following symlinks. Directories themselves are not measured.
    pub fn scan(&self, root: impl AsRef<Path>) -> Result<MeasurementTable, IntegrityError> {
        let root = root.as_ref();
        let mut pending = vec![root.to_owned()];
        let mut files = Vec::new();

        while let Some(directory) = pending.pop() {
            let read_dir =
                fs::read_dir(&directory).map_err(|source| IntegrityError::ScanDirectory {
                    path: directory.clone(),
                    source,
                })?;
            for entry in read_dir {
                let entry = entry.map_err(|source| IntegrityError::ScanDirectory {
                    path: directory.clone(),
                    source,
                })?;
                let path = entry.path();
                let metadata = match entry.metadata() {
                    Ok(metadata) => metadata,
                    Err(source) if source.kind() == io::ErrorKind::NotFound => continue,
                    Err(source) => {
                        return Err(IntegrityError::ReadAttributes {
                            path: path.clone(),
                            source,
                        });
                    }
                };
                if metadata.is_dir() {
                    pending.push(path);
                } else if metadata.is_file() || metadata.is_symlink() {
                    files.push(path);
                }
            }
        }

        files.sort();
        self.measure_paths(files)
    }

    /// Forces a digest comparison with the cached measurement.
    ///
    /// Unlike [`Self::lookup`], this always reads the file contents. It is the
    /// path to use when a caller explicitly needs to catch a content change
    /// that did not alter any cached file attribute.
    pub fn verify(
        &self,
        path: impl AsRef<Path>,
    ) -> Result<VerificationResult, IntegrityError> {
        self.verify_expected(path, None)
    }

    /// Forces a digest comparison with an explicit expected digest.
    pub fn verify_against(
        &self,
        path: impl AsRef<Path>,
        expected: &MeasurementValue,
    ) -> Result<VerificationResult, IntegrityError> {
        self.verify_expected(path, Some(expected.clone()))
    }

    /// Forces a digest verification for every row currently in the cache.
    pub fn verify_all(&self) -> Result<Vec<VerificationResult>, IntegrityError> {
        let mut paths = {
            let entries = self.read_entries();
            entries.keys().cloned().collect::<Vec<_>>()
        };
        paths.sort();
        paths
            .into_iter()
            .map(|path| self.verify(path))
            .collect()
    }

    fn verify_expected(
        &self,
        path: impl AsRef<Path>,
        explicit_expected: Option<MeasurementValue>,
    ) -> Result<VerificationResult, IntegrityError> {
        let path = path.as_ref();
        let Some(measured) = Self::measure_file(path)? else {
            let entry = self.mark_missing(path);
            return Ok(VerificationResult {
                file: path.to_owned(),
                expected: explicit_expected,
                measured: None,
                matched: false,
                attributes_changed: entry.attributes.is_some(),
                cache_status: CacheStatus::Missing,
                verified_at: entry.verified_at,
            });
        };

        let now = Utc::now();
        let cached = self.read_entries().get(path).cloned();
        let previous = cached
            .as_ref()
            .and_then(|entry| entry.measurement.clone());
        let expected = explicit_expected.or_else(|| previous.clone());
        let matched = expected
            .as_ref()
            .is_none_or(|expected| expected == &measured.measurement);
        let attributes_changed = cached
            .as_ref()
            .is_none_or(|entry| entry.attributes != Some(measured.attributes));
        let cache_status = if matched {
            CacheStatus::Valid
        } else {
            CacheStatus::ContentChanged
        };

        {
            let mut entries = self.write_entries();
            let entry = entries.entry(path.to_owned()).or_insert_with(|| MeasurementEntry {
                file: path.to_owned(),
                measurement: None,
                verified_at: now,
                cache_status: CacheStatus::Invalidated,
                attributes: None,
            });
            entry.verified_at = now;
            if matched {
                entry.measurement = Some(measured.measurement.clone());
                entry.attributes = Some(measured.attributes);
                entry.cache_status = CacheStatus::Valid;
            } else {
                entry.cache_status = cache_status;
            }
        }

        Ok(VerificationResult {
            file: path.to_owned(),
            expected,
            measured: Some(measured.measurement),
            matched,
            attributes_changed,
            cache_status,
            verified_at: now,
        })
    }

    /// Marks a cached row stale. The next [`Self::get_or_measure`] call will
    /// hash the file again.
    pub fn invalidate(&self, path: impl AsRef<Path>) -> bool {
        let path = path.as_ref();
        let mut entries = self.write_entries();
        if let Some(entry) = entries.get_mut(path) {
            entry.cache_status = CacheStatus::Invalidated;
            entry.verified_at = Utc::now();
            true
        } else {
            false
        }
    }

    /// Invalidates every row currently in the cache.
    pub fn invalidate_all(&self) {
        let now = Utc::now();
        for entry in self.write_entries().values_mut() {
            entry.cache_status = CacheStatus::Invalidated;
            entry.verified_at = now;
        }
    }

    /// Removes a row entirely.
    pub fn remove(&self, path: impl AsRef<Path>) -> Option<MeasurementEntry> {
        self.write_entries().remove(path.as_ref())
    }

    fn mark_missing(&self, path: &Path) -> MeasurementEntry {
        let entry = MeasurementEntry {
            file: path.to_owned(),
            measurement: None,
            verified_at: Utc::now(),
            cache_status: CacheStatus::Missing,
            attributes: None,
        };
        self.write_entries()
            .insert(path.to_owned(), entry.clone());
        entry
    }

    fn read_entries(&self) -> std::sync::RwLockReadGuard<'_, HashMap<PathBuf, MeasurementEntry>> {
        self.entries
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write_entries(&self) -> std::sync::RwLockWriteGuard<'_, HashMap<PathBuf, MeasurementEntry>> {
        self.entries
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn measure_file(path: &Path) -> Result<Option<MeasuredFile>, IntegrityError> {
        for _ in 0..MEASUREMENT_ATTEMPTS {
            let Some(before) = FileAttributes::read(path)? else {
                return Ok(None);
            };
            let measurement = Self::digest_file(path, &before)?;
            let Some(after) = FileAttributes::read(path)? else {
                continue;
            };
            if before == after {
                return Ok(Some(MeasuredFile {
                    attributes: before,
                    measurement,
                }));
            }
        }

        Err(IntegrityError::UnstableFile {
            path: path.to_owned(),
        })
    }

    fn digest_file(
        path: &Path,
        attributes: &FileAttributes,
    ) -> Result<MeasurementValue, IntegrityError> {
        match attributes.mode & libc::S_IFMT {
            libc::S_IFREG => {
                let mut file = File::open(path).map_err(|source| IntegrityError::ReadFile {
                    path: path.to_owned(),
                    source,
                })?;
                let mut hasher = Sha256::new();
                let mut buffer = vec![0_u8; READ_BUFFER_SIZE];
                loop {
                    let read = file.read(&mut buffer).map_err(|source| {
                        IntegrityError::ReadFile {
                            path: path.to_owned(),
                            source,
                        }
                    })?;
                    if read == 0 {
                        break;
                    }
                    hasher.update(&buffer[..read]);
                }
                let digest = hasher.finalize();
                Ok(MeasurementValue::from_sha256_digest(&digest))
            }
            libc::S_IFLNK => {
                let target = fs::read_link(path).map_err(|source| IntegrityError::ReadFile {
                    path: path.to_owned(),
                    source,
                })?;
                Ok(MeasurementValue::sha256(
                    target.as_os_str().as_encoded_bytes(),
                ))
            }
            _ => Err(IntegrityError::UnsupportedFileType {
                path: path.to_owned(),
            }),
        }
    }
}

struct MeasuredFile {
    attributes: FileAttributes,
    measurement: MeasurementValue,
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier};
    use std::thread;
    use std::time::{Duration, Instant};

    use tempfile::tempdir;

    use super::*;

    fn create_file(dir: &Path, name: &str, contents: &[u8]) -> PathBuf {
        let path = dir.join(name);
        fs::write(&path, contents).expect("write test file");
        path
    }

    fn wait_for_distinct_ctime(path: &Path, previous: &FileAttributes) {
        for _ in 0..100 {
            let current = FileAttributes::read(path).unwrap().unwrap();
            if current.ctime != previous.ctime || current.ctime_nsec != previous.ctime_nsec {
                return;
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn table_has_file_measurement_time_and_status() -> Result<(), IntegrityError> {
        let dir = tempdir().unwrap();
        let path = create_file(dir.path(), "payload", b"hello");
        let cache = IntegrityCache::new();
        let entry = cache.measure(&path)?;

        assert_eq!(entry.file, path);
        assert_eq!(
            entry.measurement.as_ref().unwrap().as_str(),
            MeasurementValue::sha256(b"hello").as_str()
        );
        assert_eq!(entry.cache_status, CacheStatus::Valid);
        assert!(entry.attributes.is_some());

        let table = cache.table();
        assert_eq!(table.len(), 1);
        assert_eq!(table.get(&path), Some(&entry));
        assert!(table.to_string().contains("| File | Measurement | Verified at | Cache status |"));
        Ok(())
    }

    #[test]
    fn lookup_hit_does_not_change_measurement() -> Result<(), IntegrityError> {
        let dir = tempdir().unwrap();
        let path = create_file(dir.path(), "payload", b"first");
        let cache = IntegrityCache::new();
        let measured = cache.measure(&path)?;

        let hit = cache.lookup(&path)?;
        assert!(hit.is_hit());
        assert_eq!(hit.entry().unwrap().measurement, measured.measurement);
        Ok(())
    }

    #[test]
    fn attribute_change_invalidates_even_when_content_is_unchanged() -> Result<(), IntegrityError> {
        let dir = tempdir().unwrap();
        let path = create_file(dir.path(), "payload", b"same contents");
        let cache = IntegrityCache::new();
        let measured = cache.measure(&path)?;
        let previous_attributes = measured.attributes.unwrap();

        let mut permissions = fs::metadata(&path).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&path, permissions).unwrap();
        wait_for_distinct_ctime(&path, &previous_attributes);

        let lookup = cache.lookup(&path)?;
        assert!(!lookup.is_hit());
        let invalidated = lookup.entry().unwrap();
        assert_eq!(invalidated.cache_status, CacheStatus::Invalidated);
        assert_eq!(invalidated.measurement, measured.measurement);

        let refreshed = cache.get_or_measure(&path)?;
        assert_eq!(refreshed.cache_status, CacheStatus::Valid);
        assert_eq!(refreshed.measurement, measured.measurement);
        assert_ne!(refreshed.attributes, Some(previous_attributes));
        Ok(())
    }

    #[test]
    fn content_change_with_unchanged_attributes_is_caught_by_verify()
    -> Result<(), IntegrityError> {
        let dir = tempdir().unwrap();
        let path = create_file(dir.path(), "payload", b"original");
        let cache = IntegrityCache::new();
        let measured = cache.measure(&path)?;

        // Simulate a content mutation whose visible metadata was restored.
        // The cached row still has the original digest and the same attributes.
        let mut forged = measured.clone();
        forged.measurement = Some(MeasurementValue::sha256(b"tampered"));
        let table = MeasurementTable {
            entries: vec![forged],
        };
        let cache = IntegrityCache::from_table(table);

        let verification = cache.verify(&path)?;
        assert!(!verification.matched);
        assert!(!verification.attributes_changed);
        assert_eq!(verification.cache_status, CacheStatus::ContentChanged);
        assert_eq!(
            verification.measured.as_ref().unwrap().as_str(),
            MeasurementValue::sha256(b"original").as_str()
        );
        assert_eq!(
            cache.table().get(&path).unwrap().cache_status,
            CacheStatus::ContentChanged
        );
        Ok(())
    }

    #[test]
    fn verify_all_checks_every_cached_file() -> Result<(), IntegrityError> {
        let dir = tempdir().unwrap();
        let first = create_file(dir.path(), "first", b"first");
        let second = create_file(dir.path(), "second", b"second");
        let cache = IntegrityCache::new();
        cache.measure_paths([&first, &second])?;

        fs::write(&first, b"changed").unwrap();
        let results = cache.verify_all()?;
        assert_eq!(results.len(), 2);
        assert!(results.iter().any(|result| result.file == first && !result.matched));
        assert!(
            results
                .iter()
                .any(|result| result.file == second && result.matched)
        );
        Ok(())
    }

    #[test]
    fn concurrent_measurements_leave_consistent_rows() -> Result<(), IntegrityError> {
        let dir = tempdir().unwrap();
        let paths: Vec<_> = (0..8)
            .map(|index| create_file(dir.path(), &format!("file-{index}"), b"payload"))
            .collect();
        let cache = Arc::new(IntegrityCache::new());
        let barrier = Arc::new(Barrier::new(paths.len()));

        let handles: Vec<_> = paths
            .iter()
            .cloned()
            .map(|path| {
                let cache = Arc::clone(&cache);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    for _ in 0..8 {
                        cache.measure(&path).unwrap();
                    }
                })
            })
            .collect();

        for handle in handles {
            handle.join().unwrap();
        }

        let table = cache.table();
        assert_eq!(table.len(), paths.len());
        for path in paths {
            let entry = table.get(&path).expect("row for measured file");
            assert_eq!(entry.cache_status, CacheStatus::Valid);
            assert!(entry.measurement.is_some());
        }
        Ok(())
    }

    #[test]
    fn concurrent_table_writes_are_atomic() -> Result<(), IntegrityError> {
        let dir = tempdir().unwrap();
        let table_path = dir.path().join("measurements.json");
        let cache = Arc::new(IntegrityCache::new());
        for index in 0..8 {
            cache.measure(create_file(
                dir.path(),
                &format!("file-{index}"),
                b"payload",
            ))?;
        }

        let barrier = Arc::new(Barrier::new(8));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let cache = Arc::clone(&cache);
                let barrier = Arc::clone(&barrier);
                let path = table_path.clone();
                thread::spawn(move || {
                    barrier.wait();
                    for _ in 0..16 {
                        cache.save(&path).unwrap();
                    }
                })
            })
            .collect();

        for handle in handles {
            handle.join().unwrap();
        }

        let loaded = MeasurementTable::load(&table_path)?;
        assert_eq!(loaded.len(), 8);
        assert!(loaded.iter().all(|entry| entry.measurement.is_some()));
        Ok(())
    }

    #[test]
    fn deleted_file_is_recorded_as_missing() -> Result<(), IntegrityError> {
        let dir = tempdir().unwrap();
        let path = create_file(dir.path(), "payload", b"temporary");
        let cache = IntegrityCache::new();
        cache.measure(&path)?;
        fs::remove_file(&path).unwrap();

        let lookup = cache.lookup(&path)?;
        assert!(matches!(lookup, CacheGet::Missing(_)));
        let entry = cache.table().get(&path).cloned().unwrap();
        assert_eq!(entry.cache_status, CacheStatus::Missing);
        assert_eq!(entry.measurement, None);

        let after = cache.get_or_measure(&path)?;
        assert_eq!(after.cache_status, CacheStatus::Missing);
        assert_eq!(after.measurement, None);
        Ok(())
    }

    #[test]
    fn saved_table_round_trips() -> Result<(), IntegrityError> {
        let dir = tempdir().unwrap();
        let path = create_file(dir.path(), "payload", b"persist");
        let cache = IntegrityCache::new();
        cache.measure(&path)?;
        let table_path = dir.path().join("measurements.json");
        cache.save(&table_path)?;

        let loaded = IntegrityCache::load(&table_path)?;
        assert_eq!(loaded.table(), cache.table());
        assert!(loaded.lookup(&path)?.is_hit());
        Ok(())
    }

    #[test]
    fn scan_does_not_follow_directory_symlinks() -> Result<(), IntegrityError> {
        use std::os::unix::fs::symlink;

        let root = tempdir().unwrap();
        let outside = tempdir().unwrap();
        let file = create_file(root.path(), "inside", b"inside");
        create_file(outside.path(), "outside", b"outside");
        let link = root.path().join("link");
        symlink(outside.path(), &link).unwrap();

        let cache = IntegrityCache::new();
        let table = cache.scan(root.path())?;
        assert_eq!(table.len(), 2);
        assert!(table.get(&file).is_some());
        assert!(table.get(&link).is_some());
        assert!(!table.iter().any(|entry| entry.file.ends_with("outside")));
        Ok(())
    }

    #[test]
    fn unsupported_file_type_is_reported() -> Result<(), IntegrityError> {
        let dir = tempdir().unwrap();
        let path = dir.path().join("directory");
        fs::create_dir(&path).unwrap();
        let cache = IntegrityCache::new();
        assert!(matches!(
            cache.measure(&path),
            Err(IntegrityError::UnsupportedFileType { .. })
        ));
        Ok(())
    }

    #[test]
    #[ignore = "100k-file performance gate; run explicitly"]
    fn hundred_thousand_cache_hits_under_300_ms() -> Result<(), IntegrityError> {
        const FILE_COUNT: usize = 100_000;
        let dir = tempdir().unwrap();
        let cache = IntegrityCache::with_capacity(FILE_COUNT);

        let paths: Vec<_> = (0..FILE_COUNT)
            .map(|index| {
                let path = dir.path().join(format!("f-{index:06}"));
                File::create(&path).unwrap();
                path
            })
            .collect();
        cache.measure_paths(&paths)?;

        let started = Instant::now();
        for path in &paths {
            assert!(cache.lookup(path)?.is_hit());
        }
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(300),
            "100k cache hits took {elapsed:?}"
        );
        Ok(())
    }
}
