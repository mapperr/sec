use std::{fs::File, io, path::Path};

use anyhow::{Context, Result};

#[cfg(unix)]
mod unix;
#[cfg(unix)]
use unix as native;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as native;

pub use native::{open_identity, open_read, private_dir, transform_in_place};

pub fn create_dirs(path: &Path) -> Result<()> {
    native::create_dirs(path).with_context(|| format!("prepare managed directory {path:?}"))
}

pub fn require_private_dir(path: &Path) -> Result<File> {
    private_dir(path).with_context(|| format!("check private directory {path:?}"))
}

pub fn remove_file(path: &Path) -> Result<()> {
    native::remove_file(path).with_context(|| format!("remove managed file {path:?}"))
}

pub fn atomic_replace(path: &Path, expected: Option<&[u8]>, data: &[u8]) -> Result<()> {
    native::atomic_replace(path, expected, data)
        .with_context(|| format!("save managed file {path:?}"))
}

pub fn lease_file(path: &Path) -> Result<File> {
    native::lease_file(path).with_context(|| format!("open snapshot for locking at {path:?}"))
}

fn rejected(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn open_regular(path: &Path, open: impl FnOnce(&Path) -> io::Result<File>) -> io::Result<File> {
    let file = open(path)?;
    if !file.metadata()?.is_file() {
        return Err(rejected("expected a regular file"));
    }
    Ok(file)
}

pub fn open_trusted(path: &Path) -> Result<File> {
    #[cfg(unix)]
    let file = open_read(path).with_context(|| format!("open trusted file {path:?}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let metadata = file
            .metadata()
            .with_context(|| format!("inspect trusted file {path:?}"))?;
        let owner = rustix::process::geteuid().as_raw();
        anyhow::ensure!(
            (metadata.uid() == owner || metadata.uid() == 0) && metadata.mode() & 0o022 == 0,
            "{path:?} must be owned by the current user or root and writable only by its owner"
        );
    }
    #[cfg(windows)]
    let file = open_identity(path).with_context(|| format!("open trusted file {path:?}"))?;
    Ok(file)
}

pub fn read_trusted(path: &Path, limit: usize) -> Result<Vec<u8>> {
    crate::common::bounded(open_trusted(path)?, limit)
        .with_context(|| format!("read trusted file {path:?}"))
}
