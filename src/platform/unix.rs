use std::{
    ffi::OsStr,
    fs::{File, Metadata},
    io,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

use anyhow::Context;
use rustix::{
    fd::OwnedFd,
    fs::{self, AtFlags, FlockOperation, Mode, OFlags},
};

use super::{open_regular, rejected};

const DIRECTORY: OFlags = OFlags::DIRECTORY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
// Android can permit searching / and /data while denying directory reads.
#[cfg(any(target_os = "linux", target_os = "android"))]
const TRAVERSE: OFlags = DIRECTORY.union(OFlags::PATH);
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const TRAVERSE: OFlags = DIRECTORY.union(OFlags::RDONLY);
const READ: OFlags = OFlags::RDONLY
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const TERMUX_FILES: &str = "/data/data/com.termux/files";

fn directory_error(error: rustix::io::Errno, context: String) -> io::Error {
    let cause = io::Error::from(error);
    let kind = cause.kind();
    let error = anyhow::Error::new(cause).context(context);
    io::Error::new(kind, error.into_boxed_dyn_error())
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn android_system_present(root: &OwnedFd) -> bool {
    // Detect Android for Linux binaries too. The marker and its parents must be
    // protected by root so ordinary Linux users cannot opt into Android trust.
    let Ok(system) = fs::openat(root, "system", TRAVERSE, Mode::empty()) else {
        return false;
    };
    let Ok(framework) = fs::openat(&system, "framework", TRAVERSE, Mode::empty()) else {
        return false;
    };
    let trusted = |info: fs::Stat| info.st_uid == 0 && info.st_mode & 0o022 == 0;
    fs::fstat(&system).is_ok_and(trusted)
        && fs::fstat(&framework).is_ok_and(trusted)
        && fs::statat(&framework, "framework-res.apk", AtFlags::SYMLINK_NOFOLLOW).is_ok_and(
            |info| {
                trusted(info)
                    && fs::FileType::from_raw_mode(info.st_mode) == fs::FileType::RegularFile
            },
        )
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn termux_path(root: &OwnedFd, path: &Path, uid: u32) -> bool {
    path.starts_with(TERMUX_FILES)
        && (10000..=19999).contains(&(uid % 100000))
        && (cfg!(target_os = "android") || android_system_present(root))
}

fn trusted_android_parent(path: &Path, uid: u32, gid: u32, mode: u32, app_uid: u32) -> bool {
    if mode & 0o002 != 0 {
        return false;
    }
    if path == Path::new(TERMUX_FILES) {
        // Android creates Context.getFilesDir() with mode 0771. The app's
        // own group can write there within the same Android sandbox.
        return uid == app_uid && gid == app_uid;
    }
    // Android init and vold manage these two ancestors as AID_SYSTEM.
    const AID_SYSTEM: u32 = 1000;
    (path == Path::new("/data") || path == Path::new("/data/data"))
        && matches!(uid, 0 | AID_SYSTEM)
        && (mode & 0o020 == 0 || matches!(gid, 0 | AID_SYSTEM))
}

fn check_directory(directory: &OwnedFd, path: &Path, owner: u32, termux: bool) -> io::Result<()> {
    let info = fs::fstat(directory)
        .map_err(|error| directory_error(error, format!("inspect directory {path:?}")))?;
    let trusted_owner = info.st_uid == 0 || info.st_uid == owner;
    let trusted_mode = info.st_mode & 0o022 == 0 || info.st_mode & 0o1000 != 0;
    // macOS and Linux use different widths for st_mode.
    #[allow(clippy::unnecessary_cast)]
    let mode = info.st_mode as u32;
    if !(trusted_owner && trusted_mode
        || termux && trusted_android_parent(path, info.st_uid, info.st_gid, mode, owner))
    {
        let expected = if termux && path == Path::new(TERMUX_FILES) {
            format!(
                "The Termux files directory may use group write without the sticky bit when both owner UID and group GID are {owner} and others lack write permission"
            )
        } else {
            format!(
                "The owner must be root or the current user (UID {owner}), and group- or other-writable directories require the sticky bit"
            )
        };
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "directory {path:?} has owner UID {}, group GID {}, and mode {:04o}. {expected}",
                info.st_uid,
                info.st_gid,
                info.st_mode & 0o7777
            ),
        ));
    }
    Ok(())
}

fn open_directory(path: &Path, create: bool) -> io::Result<OwnedFd> {
    let path = std::path::absolute(path)?;
    let mut directory = fs::open("/", TRAVERSE, Mode::empty())
        .map_err(|error| directory_error(error, "open directory \"/\" for traversal".into()))?;
    let owner = rustix::process::geteuid().as_raw();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let termux = termux_path(&directory, &path, owner);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let termux = false;
    let mut prefix = PathBuf::from("/");
    for part in path.components() {
        match part {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(name) => {
                prefix.push(name);
                let open = || fs::openat(&directory, name, TRAVERSE, Mode::empty());
                directory = match open() {
                    Err(rustix::io::Errno::NOENT) if create => {
                        match fs::mkdirat(&directory, name, Mode::RWXU) {
                            Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                            Err(error) => {
                                return Err(directory_error(
                                    error,
                                    format!("create directory {prefix:?}"),
                                ));
                            }
                        }
                        open()
                    }
                    result => result,
                }
                .map_err(|error| {
                    directory_error(error, format!("open directory {prefix:?} for traversal"))
                })?;
                check_directory(&directory, &prefix, owner, termux)?;
            }
            _ => return Err(rejected("parent traversal in a managed file path")),
        }
    }
    Ok(directory)
}

fn parent_and_name(path: &Path) -> io::Result<(OwnedFd, &OsStr)> {
    let parent = path
        .parent()
        .ok_or_else(|| rejected("path has no parent"))?;
    let name = path
        .file_name()
        .ok_or_else(|| rejected("path has no filename"))?;
    Ok((
        open_directory(
            if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            },
            false,
        )?,
        name,
    ))
}

fn lockable_directory(directory: OwnedFd, _path: &Path) -> io::Result<OwnedFd> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        // Reopen the same directory inode for flock and fsync.
        fs::openat(
            &directory,
            ".",
            DIRECTORY.union(OFlags::RDONLY),
            Mode::empty(),
        )
        .map_err(|error| directory_error(error, format!("open directory {_path:?} for locking")))
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    Ok(directory)
}

fn lock_parent(path: &Path) -> io::Result<(OwnedFd, &OsStr)> {
    let (parent, name) = parent_and_name(path)?;
    let parent_path = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = lockable_directory(parent, parent_path)?;
    fs::flock(&parent, FlockOperation::LockExclusive)
        .map_err(|error| directory_error(error, format!("lock directory {parent_path:?}")))?;
    Ok((parent, name))
}

fn require_single_link(metadata: &Metadata) -> io::Result<()> {
    if metadata.nlink() != 1 {
        return Err(rejected(
            "file has multiple hard links. Use a regular file with a single link",
        ));
    }
    Ok(())
}

pub fn open_read(path: &Path) -> io::Result<File> {
    open_regular(path, |path| {
        let (parent, name) = parent_and_name(path)?;
        let file = File::from(fs::openat(&parent, name, READ, Mode::empty())?);
        require_single_link(&file.metadata()?)?;
        Ok(file)
    })
}

pub fn open_identity(path: &Path) -> io::Result<File> {
    let file = open_read(path)?;
    let info = file.metadata()?;
    if info.uid() != rustix::process::geteuid().as_raw() || info.mode() & 0o077 != 0 {
        return Err(rejected(
            "file must be owned by the current user with no group or other permissions. Check the owner and set owner-only permissions such as mode 0600",
        ));
    }
    Ok(file)
}

struct Temporary<'a> {
    parent: &'a OwnedFd,
    name: String,
    file: File,
}

impl Temporary<'_> {
    fn create(parent: &OwnedFd) -> io::Result<Temporary<'_>> {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|error| io::Error::other(error.to_string()))?;
        let name = format!(".sec-{:032x}.tmp", u128::from_be_bytes(nonce));
        let fd = fs::openat(
            parent,
            name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?;
        let output = Temporary {
            parent,
            name,
            file: File::from(fd),
        };
        fs::fchmod(&output.file, Mode::RUSR | Mode::WUSR)?;
        Ok(output)
    }
}

impl Drop for Temporary<'_> {
    fn drop(&mut self) {
        let _ = fs::unlinkat(self.parent, self.name.as_str(), AtFlags::empty());
    }
}

pub fn transform_in_place(
    path: &Path,
    transform: impl FnOnce(&mut File, &mut File) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let (parent, name) = lock_parent(path)
        .context("open the parent directory. Check that the path uses real directories with trusted ownership and permissions")?;
    let mut input = File::from(fs::openat(&parent, name, READ, Mode::empty())
        .context("open the input file. Check that it exists, is readable, and is a regular file without symlinks")?);
    let before = input.metadata()?;
    if !before.is_file() {
        return Err(rejected("expected a regular file").into());
    }
    require_single_link(&before)?;
    let mut output =
        Temporary::create(&parent).context("create a private temporary file beside the input")?;
    transform(&mut input, &mut output.file)?;
    output
        .file
        .sync_all()
        .context("sync the temporary file. Check free space and filesystem health")?;
    let current = fs::statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW)
        .context("recheck the input before replacing it")?;
    if !same_file(&before, &current) {
        anyhow::bail!("input changed during processing. Review the current file before retrying");
    }
    fs::renameat(&parent, output.name.as_str(), &parent, name)
        .context("replace the input with the processed file")?;
    #[cfg(target_os = "linux")]
    fs::fsync(&parent).context(
        "file was replaced but the directory could not be synced. Check the file before retrying",
    )?;
    Ok(())
}

pub fn private_dir(path: &Path) -> io::Result<File> {
    let file = File::from(open_directory(path, false)?);
    let metadata = file.metadata()?;
    if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
        return Err(rejected(
            "directory must be owned by the current user with no group or other permissions. Check the owner and mode 0700",
        ));
    }
    Ok(file)
}

pub fn create_dirs(path: &Path) -> io::Result<()> {
    open_directory(path, true).map(drop)
}

pub fn atomic_replace(path: &Path, expected: Option<&[u8]>, data: &[u8]) -> anyhow::Result<()> {
    use std::io::{Read, Write};
    let (parent, name) = lock_parent(path)?;
    let original = match fs::openat(&parent, name, READ, Mode::empty()) {
        Ok(fd) => {
            let file = File::from(fd);
            let metadata = file.metadata()?;
            if !metadata.is_file() {
                return Err(rejected("expected a regular destination").into());
            }
            require_single_link(&metadata)?;
            let Some(value) = expected else {
                return Err(rejected("destination appeared during the operation. Review the current file before retrying").into());
            };
            let mut current = Vec::new();
            file.take(value.len() as u64 + 1)
                .read_to_end(&mut current)?;
            if current != value {
                return Err(rejected("destination changed during the operation. Review the current file before retrying").into());
            }
            Some(metadata)
        }
        Err(rustix::io::Errno::NOENT) if expected.is_none() => None,
        Err(error) => return Err(error.into()),
    };
    let mut output = Temporary::create(&parent)?;
    output.file.write_all(data)?;
    output.file.sync_all()?;
    let current = fs::statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW);
    let unchanged = match (original, current) {
        (None, Err(rustix::io::Errno::NOENT)) => true,
        (Some(before), Ok(after)) => same_file(&before, &after),
        _ => false,
    };
    if !unchanged {
        return Err(rejected(
            "destination changed during the operation. Review the current file before retrying",
        )
        .into());
    }
    fs::renameat(&parent, output.name.as_str(), &parent, name)?;
    #[cfg(target_os = "linux")]
    fs::fsync(&parent).context(
        "file was replaced but the directory could not be synced. Check the file before retrying",
    )?;
    Ok(())
}

#[allow(clippy::unnecessary_cast)] // Apple and Linux use different widths for stat fields.
fn same_file(before: &Metadata, after: &fs::Stat) -> bool {
    after.st_dev as u64 == before.dev()
        && after.st_ino as u64 == before.ino()
        && after.st_ctime as i64 == before.ctime()
        && after.st_ctime_nsec as i64 == before.ctime_nsec()
        && after.st_size as u64 == before.len()
        && after.st_nlink == 1
}

pub fn remove_file(path: &Path) -> io::Result<()> {
    let (parent, name) = lock_parent(path)?;
    let source = File::from(fs::openat(&parent, name, READ, Mode::empty())?);
    let metadata = source.metadata()?;
    if !metadata.is_file() {
        return Err(rejected("expected a regular file"));
    }
    require_single_link(&metadata)?;
    fs::unlinkat(&parent, name, AtFlags::empty())?;
    Ok(())
}

pub fn lease_file(path: &Path) -> io::Result<File> {
    lockable_directory(open_directory(path, false)?, path).map(File::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_parent_trust_is_limited_to_system_ancestors() {
        for path in ["/data", "/data/data"] {
            let path = Path::new(path);
            assert!(trusted_android_parent(path, 1000, 1000, 0o771, 10339));
            assert!(!trusted_android_parent(path, 1000, 1000, 0o773, 10339));
            assert!(!trusted_android_parent(path, 1000, 2000, 0o771, 10339));
            assert!(!trusted_android_parent(path, 10001, 1000, 0o771, 10339));
        }
        assert!(!trusted_android_parent(
            Path::new("/data/data/com.termux"),
            1000,
            1000,
            0o771,
            10339,
        ));
    }

    #[test]
    fn termux_files_allows_the_apps_own_group_to_write() {
        let path = Path::new(TERMUX_FILES);
        let app_uid = 10339;
        assert!(trusted_android_parent(
            path, app_uid, app_uid, 0o771, app_uid
        ));
        assert!(!trusted_android_parent(path, app_uid, 2000, 0o771, app_uid));
        assert!(!trusted_android_parent(
            path, 10340, app_uid, 0o771, app_uid
        ));
        assert!(!trusted_android_parent(
            path, app_uid, app_uid, 0o773, app_uid
        ));
        assert!(!trusted_android_parent(
            &path.join("home"),
            app_uid,
            app_uid,
            0o771,
            app_uid
        ));
    }
}
