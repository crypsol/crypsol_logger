//! File backend owned by the writer thread: one buffered handle per recently used stream,
//! rotation by date and size, and retention that only ever touches this logger's own closed
//! files.
//!
//! Layout (unchanged from 0.3.x): `{LOG_FILE_DIR}/{LOG_GROUP}/{YYYY-MM-DD}-{stream}.log`;
//! size rotation adds an index: `{YYYY-MM-DD}-{stream}.{n}.log`.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

const BUFFER_BYTES: usize = 256 * 1024;
// Another process sharing the directory may still be appending to a file that is closed here.
const RECENT_WRITE_GUARD: Duration = Duration::from_secs(600);

struct OpenFile {
    date: String,
    index: u32,
    path: PathBuf,
    writer: BufWriter<File>,
    size: u64,
    last_used: u64,
}

pub struct FileSink {
    root: PathBuf,
    max_bytes: u64,
    retention: Duration,
    retention_bytes: u64,
    delete_batch_bytes: u64,
    max_open: usize,
    open: HashMap<String, OpenFile>,
    uses: u64,
}

pub struct RetentionPolicy {
    pub max_file_bytes: u64,
    pub retention: Duration,
    pub retention_bytes: u64,
    pub delete_batch_bytes: u64,
    pub max_open_files: usize,
}

/// Stream names come from callers (`log_custom!`); they must never escape the log directory.
pub fn safe_stream_name(stream: &str) -> String {
    let cleaned: String = stream
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "_".to_owned()
    } else {
        cleaned
    }
}

fn file_name(date: &str, stream: &str, index: u32) -> String {
    if index == 0 {
        format!("{date}-{stream}.log")
    } else {
        format!("{date}-{stream}.{index}.log")
    }
}

/// True for names this logger creates: `YYYY-MM-DD-<stream>[.<n>].log`.
fn is_owned_log_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    name.ends_with(".log")
        && bytes.len() > 15
        && bytes[..10].iter().enumerate().all(|(i, b)| {
            if i == 4 || i == 7 {
                *b == b'-'
            } else {
                b.is_ascii_digit()
            }
        })
        && bytes[10] == b'-'
}

impl FileSink {
    pub fn new(dir: &Path, group: &str, policy: RetentionPolicy) -> Self {
        Self {
            root: dir.join(safe_stream_name(group)),
            max_bytes: policy.max_file_bytes,
            retention: policy.retention,
            retention_bytes: policy.retention_bytes,
            delete_batch_bytes: policy.delete_batch_bytes,
            max_open: policy.max_open_files,
            open: HashMap::new(),
            uses: 0,
        }
    }

    pub fn write(&mut self, stream: &str, date: &str, line: &[u8]) -> io::Result<()> {
        let len = line.len() as u64;
        let rotate_to = match self.open.get(stream) {
            Some(f) if f.date == date && f.size + len <= self.max_bytes => None,
            Some(f) if f.date == date => Some(f.index + 1),
            _ => Some(0),
        };
        if let Some(index) = rotate_to {
            if let Some(mut old) = self.open.remove(stream) {
                old.writer.flush()?;
            } else if self.open.len() >= self.max_open {
                self.close_least_recently_used()?;
            }
            let opened = self.open_file(stream, date, index)?;
            self.open.insert(stream.to_owned(), opened);
        }
        let Some(file) = self.open.get_mut(stream) else {
            return Err(io::Error::other("log file missing after open"));
        };
        self.uses += 1;
        file.last_used = self.uses;
        file.writer.write_all(line)?;
        file.size += len;
        Ok(())
    }

    /// Bounds open handles and their buffers when callers use many `log_custom!` streams; a
    /// closed stream is reopened in append mode on its next line.
    fn close_least_recently_used(&mut self) -> io::Result<()> {
        let oldest = self
            .open
            .iter()
            .min_by_key(|(_, f)| f.last_used)
            .map(|(stream, _)| stream.clone());
        match oldest.and_then(|stream| self.open.remove(&stream)) {
            Some(mut file) => file.writer.flush(),
            None => Ok(()),
        }
    }

    fn open_file(&self, stream: &str, date: &str, mut index: u32) -> io::Result<OpenFile> {
        fs::create_dir_all(&self.root)?;
        loop {
            let path = self.root.join(file_name(date, stream, index));
            let size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            if size >= self.max_bytes {
                index += 1;
                continue;
            }
            let file = OpenOptions::new().create(true).append(true).open(&path)?;
            return Ok(OpenFile {
                date: date.to_owned(),
                index,
                path,
                writer: BufWriter::with_capacity(BUFFER_BYTES, file),
                size,
                last_used: 0,
            });
        }
    }

    /// Flushes every stream even if one fails, so one bad file cannot hold back the others.
    /// Returns the first error.
    pub fn flush(&mut self) -> io::Result<()> {
        let mut result = Ok(());
        for file in self.open.values_mut() {
            if let Err(e) = file.writer.flush()
                && result.is_ok()
            {
                result = Err(e);
            }
        }
        result
    }

    /// Deletes this logger's closed files older than the retention period, then, if the
    /// directory is still above the size budget, the oldest closed files until one delete batch
    /// is freed. Files currently open or modified within the last ten minutes are never deleted.
    /// Returns how many files were removed.
    pub fn cleanup(&mut self, now: SystemTime) -> io::Result<usize> {
        let active: Vec<&Path> = self.open.values().map(|f| f.path.as_path()).collect();
        let mut candidates = Vec::new();
        let mut total: u64 = 0;
        let entries = match fs::read_dir(&self.root) {
            Ok(entries) => entries,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e),
        };
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let meta = entry.metadata()?;
            if !meta.is_file() || !is_owned_log_name(name) {
                continue;
            }
            total += meta.len();
            let path = entry.path();
            let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            let recent = now.duration_since(modified).unwrap_or_default() < RECENT_WRITE_GUARD;
            if !recent && !active.contains(&path.as_path()) {
                candidates.push((path, modified, meta.len()));
            }
        }

        let mut removed = 0;
        candidates.sort_by_key(|(_, modified, _)| *modified);
        let mut kept = Vec::with_capacity(candidates.len());
        for (path, modified, size) in candidates {
            if now.duration_since(modified).unwrap_or_default() > self.retention {
                fs::remove_file(&path)?;
                total = total.saturating_sub(size);
                removed += 1;
            } else {
                kept.push((path, size));
            }
        }
        if total > self.retention_bytes {
            let mut freed = 0;
            for (path, size) in kept {
                if freed >= self.delete_batch_bytes {
                    break;
                }
                fs::remove_file(&path)?;
                freed += size;
                removed += 1;
            }
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sink(dir: &Path, max_file_bytes: u64, retention_bytes: u64) -> FileSink {
        FileSink::new(
            dir,
            "svc",
            RetentionPolicy {
                max_file_bytes,
                retention: Duration::from_secs(3600),
                retention_bytes,
                delete_batch_bytes: 1,
                max_open_files: 64,
            },
        )
    }

    fn set_age(path: &Path, age: Duration) {
        File::options()
            .write(true)
            .open(path)
            .expect("open")
            .set_modified(SystemTime::now() - age)
            .expect("mtime");
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("dir")
            .map(|e| e.expect("entry").file_name().into_string().expect("utf8"))
            .collect();
        names.sort();
        names
    }

    #[test]
    fn stream_names_cannot_escape_the_directory() {
        assert_eq!(safe_stream_name("../../etc/passwd"), "______etc_passwd");
        assert_eq!(safe_stream_name("Orders-1_x"), "Orders-1_x");
        assert_eq!(safe_stream_name(""), "_");
    }

    #[test]
    fn owned_names_are_recognised() {
        assert!(is_owned_log_name("2026-12-13-Informational_Responses.log"));
        assert!(is_owned_log_name("2026-12-13-Orders.3.log"));
        assert!(!is_owned_log_name("important.log"));
        assert!(!is_owned_log_name("2026-12-13-x.txt"));
        assert!(!is_owned_log_name("database-backup-2026.log"));
    }

    #[test]
    fn rotates_by_date_and_size() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut s = sink(dir.path(), 20, u64::MAX);
        s.write("Info", "2026-12-13", b"0123456789\n")
            .expect("write");
        s.write("Info", "2026-12-13", b"0123456789\n")
            .expect("write");
        s.write("Info", "2026-12-14", b"next day\n").expect("write");
        s.flush().expect("flush");
        assert_eq!(
            names(&dir.path().join("svc")),
            vec![
                "2026-12-13-Info.1.log",
                "2026-12-13-Info.log",
                "2026-12-14-Info.log"
            ]
        );
    }

    #[test]
    fn cleanup_never_touches_foreign_or_active_files() {
        let dir = tempfile::tempdir().expect("tmp");
        let root = dir.path().join("svc");
        fs::create_dir_all(&root).expect("dir");
        fs::write(root.join("keep-me.txt"), b"user data").expect("write");
        fs::write(root.join("2026-01-01-Old.log"), vec![b'x'; 64]).expect("write");
        set_age(
            &root.join("2026-01-01-Old.log"),
            Duration::from_secs(20 * 60),
        );
        let mut s = sink(dir.path(), 1024, 10);
        s.write("Info", "2026-12-13", b"active line\n")
            .expect("write");
        s.flush().expect("flush");

        let removed = s.cleanup(SystemTime::now()).expect("cleanup");
        assert_eq!(removed, 1);
        assert_eq!(names(&root), vec!["2026-12-13-Info.log", "keep-me.txt"]);

        let far_future = SystemTime::now() + Duration::from_secs(10 * 24 * 3600);
        s.cleanup(far_future).expect("cleanup");
        assert!(
            root.join("2026-12-13-Info.log").exists(),
            "active file must survive retention"
        );
    }

    #[test]
    fn recently_written_files_are_never_deleted() {
        let dir = tempfile::tempdir().expect("tmp");
        let root = dir.path().join("svc");
        fs::create_dir_all(&root).expect("dir");
        fs::write(root.join("2026-12-13-Other.log"), vec![b'x'; 64]).expect("write");
        let mut s = FileSink::new(
            dir.path(),
            "svc",
            RetentionPolicy {
                max_file_bytes: 1024,
                retention: Duration::ZERO,
                retention_bytes: 0,
                delete_batch_bytes: u64::MAX,
                max_open_files: 64,
            },
        );
        assert_eq!(s.cleanup(SystemTime::now()).expect("cleanup"), 0);
        assert!(root.join("2026-12-13-Other.log").exists());
    }

    #[test]
    fn closes_least_recently_used_stream() {
        let dir = tempfile::tempdir().expect("tmp");
        let root = dir.path().join("svc");
        let mut s = sink(dir.path(), 1024, u64::MAX);
        s.max_open = 2;
        s.write("A", "2026-12-13", b"a1\n").expect("write");
        s.write("B", "2026-12-13", b"b1\n").expect("write");
        s.write("A", "2026-12-13", b"a2\n").expect("write");
        s.write("C", "2026-12-13", b"c1\n").expect("write");
        assert_eq!(s.open.len(), 2);
        assert!(!s.open.contains_key("B"), "B was least recently used");
        assert_eq!(
            fs::read_to_string(root.join("2026-12-13-B.log")).expect("read"),
            "b1\n",
            "a closed stream is flushed"
        );
        s.write("B", "2026-12-13", b"b2\n").expect("write");
        s.flush().expect("flush");
        assert_eq!(
            fs::read_to_string(root.join("2026-12-13-B.log")).expect("read"),
            "b1\nb2\n",
            "a reopened stream appends"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn flush_reaches_every_stream_and_returns_the_first_error() {
        let dir = tempfile::tempdir().expect("tmp");
        let root = dir.path().join("svc");
        let mut s = sink(dir.path(), 1024, u64::MAX);
        for stream in ["S0", "S1", "S2", "S3", "S4", "S5", "S6"] {
            s.write(stream, "2026-12-13", b"line\n").expect("write");
        }
        // Writes to /dev/full fail with ENOSPC, so this buffer cannot be flushed.
        let mut full = BufWriter::new(
            OpenOptions::new()
                .write(true)
                .open("/dev/full")
                .expect("/dev/full"),
        );
        full.write_all(b"line\n").expect("buffered");
        s.open.insert(
            "Full".into(),
            OpenFile {
                date: "2026-12-13".into(),
                index: 0,
                path: PathBuf::from("/dev/full"),
                writer: full,
                size: 5,
                last_used: 0,
            },
        );
        assert!(s.flush().is_err());
        for stream in ["S0", "S1", "S2", "S3", "S4", "S5", "S6"] {
            assert_eq!(
                fs::read_to_string(root.join(format!("2026-12-13-{stream}.log"))).expect("read"),
                "line\n"
            );
        }
    }
}
