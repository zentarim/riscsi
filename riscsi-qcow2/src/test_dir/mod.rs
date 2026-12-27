//! A scratch directory for tests, removed on drop.

use std::path::{Path, PathBuf};

pub(crate) struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// Create an empty directory under the system temp directory. `label`
    /// names the test module in the directory name.
    pub(crate) fn new(label: &str) -> Self {
        Self::new_in(&std::env::temp_dir(), label)
    }

    /// As [`Self::new`], under `parent`, for a test that needs the file
    /// system there rather than the temp directory's.
    pub(crate) fn new_in(parent: &Path, label: &str) -> Self {
        let path = parent.join(format!(
            "riscsi-qcow2-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}
