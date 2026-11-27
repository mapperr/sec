use std::{
    collections::BTreeSet,
    env,
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

use crate::{
    common as c,
    git::{self, Git},
    platform,
    store::{self, Store},
};

fn parse(source: &str) -> Result<(&str, String)> {
    let (base, pin) = source.split_once('#').unwrap_or((source, ""));
    let url = base
        .strip_prefix("git+ssh://")
        .or_else(|| base.strip_prefix("git+https://"))
        .context("unsupported remote store URL. Use git+ssh://HOST/PATH or git+https://HOST/PATH. See `sec store remote-git --help`")?;
    ensure!(
        !base
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\' || c == '?'),
        "remote store URL contains unsupported characters. Check for whitespace, control characters, backslashes, or a query string"
    );
    let (host, path) = url
        .split_once('/')
        .context("remote store URL must include a host and repository path")?;
    let (user, server) = host.rsplit_once('@').unwrap_or(("", host));
    ensure!(
        !server.is_empty()
            && !server.starts_with('-')
            && !server.contains('%')
            && !path.is_empty()
            && !user.starts_with('-')
            && !user.contains([':', '%', '@'])
            && (!base.starts_with("git+https://") || !host.contains('@')),
        "invalid host, user, or repository path in remote store URL. Use a nonempty host and path, and supply a username only for SSH"
    );
    ensure!(
        !source.contains('#') || git::valid_oid(pin),
        "remote commit pin after # must be a full 40- or 64-character hexadecimal commit ID"
    );
    Ok((base, pin.to_ascii_lowercase()))
}

fn authorization(origin: &str, pin: &str) -> Result<Value> {
    c::record("remote", &[origin, pin])?
        .or(c::record("remote", &[origin, "signed"])?)
        .context("remote store has no matching approval for this source and pin. Verify both, then see `sec store remote-git trust --help` for pinned or SSH-signed trust")
}

fn cache() -> Result<PathBuf> {
    let directory = match c::var("SEC_STORE_CACHE_DIR") {
        Some(path) => PathBuf::from(path),
        None => c::base("XDG_CACHE_HOME", ".cache", "LOCALAPPDATA")?.join("sec/stores"),
    };
    platform::create_dirs(&directory)?;
    platform::require_private_dir(&directory).context(
        "check the remote store cache. Set SEC_STORE_CACHE_DIR to a private directory if needed",
    )?;
    directory
        .canonicalize()
        .with_context(|| format!("resolve remote store cache {directory:?}"))
}

fn cache_lock(root: &Path) -> Result<File> {
    let file = root.join(".lock");
    match platform::open_identity(&file) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let _ = c::write_new(&file, b"");
        }
        Err(error) => {
            return Err(error).with_context(|| format!("validate remote cache lock {file:?}"));
        }
    }
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&file)
        .with_context(|| format!("open remote cache lock {file:?}"))?;
    lock.lock()
        .with_context(|| format!("acquire remote cache lock {file:?}"))?;
    Ok(lock)
}

fn snapshot_name(name: &str) -> bool {
    name.strip_prefix("snap.")
        .is_some_and(|token| !token.is_empty() && token.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn pointer(path: &Path) -> Result<Option<String>> {
    let pointer = path.join("current");
    let Some(current) = c::optional(&pointer, 128)? else {
        return Ok(None);
    };
    let current = c::utf8(&current)
        .with_context(|| format!("read remote snapshot pointer {pointer:?}"))?
        .trim_end_matches(['\r', '\n']);
    ensure!(
        snapshot_name(current),
        "invalid snapshot pointer in {pointer:?}. Check the remote cache for damage and recover it from a trusted source"
    );
    Ok(Some(current.into()))
}

fn cache_size(root: &Path) -> Result<u64> {
    let mut size = 0u64;
    for item in fs::read_dir(root)? {
        let item = item?;
        let metadata = fs::symlink_metadata(item.path())?;
        ensure!(
            !metadata.file_type().is_symlink(),
            "symlink in remote cache"
        );
        if metadata.is_dir() {
            size = size.saturating_add(cache_size(&item.path())?);
        } else {
            size = size.saturating_add(metadata.len());
        }
    }
    Ok(size)
}

pub fn lease(store: &Store) -> Result<File> {
    let file = platform::lease_file(&store.root)?;
    file.lock_shared()
        .with_context(|| format!("lock cached snapshot {:?}", store.root))?;
    ensure!(
        store.root.is_dir(),
        "cached snapshot {:?} changed while it was being opened. Retry the store operation",
        store.root
    );
    Ok(file)
}

fn verify(
    origin: &str,
    pin: &str,
    trust: &Value,
    path: &Path,
    materialize: bool,
) -> Result<String> {
    platform::require_private_dir(path)?;
    let repository = path.join(".sec-remote-git");
    platform::require_private_dir(&repository)?;
    let git = Git::isolated(&repository);
    let commit = if materialize {
        git.text(&["rev-parse", "FETCH_HEAD^{commit}"])?
    } else {
        ensure!(
            c::utf8(&c::read(&path.join(".sec-remote-source"), c::CONFIG)?)?.trim_end() == origin,
            "snapshot {path:?} records a different source. Check the requested source and the cache location"
        );
        c::utf8(&c::read(&path.join(".sec-remote-commit"), 128)?)?
            .trim_end()
            .to_owned()
    };
    ensure!(
        git::valid_oid(&commit) && (pin.is_empty() || commit == pin),
        "snapshot {path:?} has an invalid commit ID or differs from the requested pin. Verify the configured revision and snapshot source"
    );
    if let Some(keys) = trust["signers"].as_str() {
        let signers = STANDARD.decode(keys).map_err(|_| anyhow::anyhow!("the stored remote signer policy is invalid. Restore a trusted approval record or review and authorize the source again"))?;
        git::verify_commit(&git, &commit, &signers)?;
    } else {
        ensure!(
            trust["pin"] == commit,
            "commit {commit} differs from the approved revision. Verify the source and intended revision before changing its approval"
        );
    }
    let files = git::tree(&git, &commit, "")?;
    ensure!(
        files.iter().any(|(name, _)| name.starts_with("secrets/")),
        "verified commit {commit} has no managed paths under secrets/. Check the selected revision and store layout"
    );
    if materialize {
        for (name, data) in &files {
            let target = path.join(name);
            platform::create_dirs(target.parent().unwrap())?;
            c::write_new(&target, data)?;
        }
        c::write_new(
            &path.join(".sec-remote-source"),
            format!("{origin}\n").as_bytes(),
        )?;
        c::write_new(
            &path.join(".sec-remote-commit"),
            format!("{commit}\n").as_bytes(),
        )?;
    } else {
        let expected = files
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<BTreeSet<_>>();
        let mut actual = BTreeSet::new();
        for item in fs::read_dir(path)? {
            let item = item?;
            let name = item
                .file_name()
                .into_string()
                .map_err(|_| anyhow::anyhow!("non-UTF-8 snapshot path"))?;
            let kind = item.file_type()?;
            ensure!(
                !kind.is_symlink(),
                "snapshot {path:?} contains symlink {name:?}. Restore the snapshot from its verified Git source"
            );
            match name.as_str() {
                ".sec-remote-git" if kind.is_dir() => {}
                ".sec-remote-source" | ".sec-remote-commit" if kind.is_file() => {}
                "secrets" | "manifests" if kind.is_dir() => {
                    for (entry, _) in c::lines(&item.path())? {
                        actual.insert(format!("{name}/{entry}"));
                    }
                }
                _ if kind.is_file() => {
                    actual.insert(name);
                }
                _ => bail!("unverified directory in remote snapshot: {name:?}"),
            }
        }
        ensure!(
            actual.iter().map(String::as_str).collect::<BTreeSet<_>>() == expected,
            "snapshot {path:?} has unexpected or missing files. Compare it with verified commit {commit}"
        );
        for (name, bytes) in &files {
            ensure!(
                c::read(&path.join(name), c::CIPHER)? == *bytes,
                "file {name:?} in snapshot {path:?} differs from verified commit {commit}. Restore the snapshot from its verified Git source"
            );
        }
        let store = Store {
            root: path.to_owned(),
            origin: origin.into(),
            remote: true,
        };
        for (name, bytes) in files {
            if name.starts_with("secrets/") && name.ends_with(".age") {
                store::certify(&store, &path.join(name), &bytes, None)?;
            }
        }
    }
    Ok(commit)
}

fn fetch(
    origin: &str,
    pin: &str,
    trust: &Value,
    path: &Path,
    previous: Option<&str>,
) -> Result<String> {
    ensure!(
        !c::on("SEC_STORE_OFFLINE"),
        "this operation requires a fetch, but SEC_STORE_OFFLINE=1. Use an existing verified snapshot or unset SEC_STORE_OFFLINE when the trusted remote is reachable"
    );
    ensure!(
        fs::read_dir(path)?.next().is_none(),
        "snapshot destination {path:?} must be empty. Choose a new private directory"
    );
    let repository = path.join(".sec-remote-git");
    let mut init = vec!["init", "--quiet", "--bare", "--template="];
    if pin.len() == 64 {
        init.push("--object-format=sha256");
    }
    let name = c::path_string(&repository)?;
    init.push(&name);
    Git::isolated(path).run(&init)?;
    platform::require_private_dir(&repository)?;
    let git = Git::isolated(&repository);
    let depth = if pin.is_empty() && previous.is_some() {
        "64"
    } else {
        "1"
    };
    let target = if pin.is_empty() { "HEAD" } else { pin };
    git.run(&[
        "fetch",
        "--quiet",
        "--force",
        "--no-tags",
        "--depth",
        depth,
        "--",
        &origin[4..],
        target,
    ]).with_context(|| {
        let transport_checks = if origin.starts_with("git+ssh://") {
            "Check Git's stderr, the repository path, your SSH credentials, and its trusted host key"
        } else {
            "Check Git's stderr, the repository path, HTTPS credentials, and the TLS certificate chain"
        };
        format!("fetch remote store revision {target}. {transport_checks}")
    })?;
    let commit = verify(origin, pin, trust, path, true)?;
    if pin.is_empty()
        && let Some(old) = previous
    {
        ensure!(
            git::valid_oid(old) && git.status(&["merge-base", "--is-ancestor", old, &commit])?,
            "fetched commit {commit} could not be verified as a descendant of the last accepted snapshot. Check for remote history rewrites or a gap beyond the 64-commit fetch depth"
        );
    }
    Ok(commit)
}

pub fn resolve(source: &str, update: bool) -> Result<Store> {
    let (origin, pin) = parse(source)?;
    let trust = authorization(origin, &pin)?;
    let root = cache()?;
    let _lock = cache_lock(&root)?;
    // Match the cache identifier used by the existing scripts.
    let id = Git::local(&env::current_dir()?)
        .input(&["hash-object", "--stdin"], source.as_bytes().to_vec())?;
    let id = c::utf8(&id)?.trim_end();
    ensure!(git::valid_oid(id), "invalid source identifier");
    let parent = root.join(id);
    platform::create_dirs(&parent)?;
    platform::require_private_dir(&parent)?;
    let current = pointer(&parent)?;
    if !update && let Some(name) = current {
        let path = parent.join(name);
        verify(origin, &pin, &trust, &path, false)
            .with_context(|| format!("verify cached store snapshot {path:?}"))?;
        return Ok(Store {
            root: path,
            origin: origin.into(),
            remote: true,
        });
    }
    ensure!(
        cache_size(&root)? < 256 * c::CONFIG as u64,
        "remote cache {root:?} has reached its 256 MiB limit. Run `sec store cache prune` to remove obsolete snapshots"
    );
    let mut previous = c::record::<Value>("remote-head", &origin)?
        .and_then(|record| record["commit"].as_str().map(str::to_owned));
    if previous.is_none()
        && let Some(name) = &current
    {
        let value = c::read(&parent.join(name).join(".sec-remote-commit"), 128)?;
        previous = Some(c::utf8(&value)?.trim_end().to_owned());
    }
    let temporary = tempfile::Builder::new()
        .prefix(".fetch.")
        .tempdir_in(&parent)
        .with_context(|| format!("create a temporary snapshot in {parent:?}"))?;
    let commit = fetch(origin, &pin, &trust, temporary.path(), previous.as_deref())?;
    ensure!(
        cache_size(&root)? <= 256 * c::CONFIG as u64,
        "new snapshot would exceed the 256 MiB limit for remote cache {root:?}. Run `sec store cache prune` or reduce the size of the upstream store"
    );
    let token = temporary.path().file_name().unwrap().to_string_lossy();
    let name = format!(
        "snap.{}",
        token
            .strip_prefix(".fetch.")
            .context("invalid snapshot token")?
    );
    ensure!(snapshot_name(&name), "invalid snapshot name");
    let path = parent.join(&name);
    fs::rename(temporary.path(), &path)
        .with_context(|| format!("publish the verified snapshot at {path:?}"))?;
    verify(origin, &pin, &trust, &path, false)?;
    if pin.is_empty() {
        c::write_record("remote-head", &origin, &json!({"commit": commit}))?;
    }
    let pointer = parent.join("current");
    let previous = c::optional(&pointer, 128)?;
    platform::atomic_replace(
        &pointer,
        previous.as_deref(),
        format!("{name}\n").as_bytes(),
    )?;
    Ok(Store {
        root: path,
        origin: origin.into(),
        remote: true,
    })
}

pub fn prune() -> Result<()> {
    prune_path(&cache()?)
}

fn prune_path(cache: &Path) -> Result<()> {
    platform::require_private_dir(cache)?;
    let _lock = cache_lock(cache)?;
    for item in fs::read_dir(cache)? {
        let item = item?;
        if !git::valid_oid(&item.file_name().to_string_lossy()) {
            continue;
        }
        let parent = item.path();
        platform::require_private_dir(&parent)?;
        let Some(current) = pointer(&parent)? else {
            continue;
        };
        for snapshot in fs::read_dir(parent)? {
            let snapshot = snapshot?;
            let name = snapshot.file_name();
            let name = name.to_string_lossy();
            if name == current || !snapshot_name(&name) {
                continue;
            }
            let path = snapshot.path();
            platform::require_private_dir(&path)?;
            let file = platform::lease_file(&path)?;
            match file.try_lock() {
                Err(std::fs::TryLockError::WouldBlock) => continue,
                Err(std::fs::TryLockError::Error(error)) => {
                    return Err(error)
                        .with_context(|| format!("lock obsolete snapshot {path:?} for pruning"));
                }
                Ok(()) => {}
            }
            #[cfg(windows)]
            drop(file); // The cache lock prevents concurrent resolution throughout removal.
            fs::remove_dir_all(&path)
                .with_context(|| format!("prune obsolete snapshot {path:?}"))?;
            println!("removed {}", path.display());
        }
    }
    Ok(())
}

pub fn cli(args: &[String]) -> Result<i32> {
    match args {
        [flag] if matches!(flag.as_str(), "--version" | "-V" | "version") => {
            println!("sec-store-remote-git {}", env!("CARGO_PKG_VERSION"))
        }
        [cmd, source] | [cmd, source, _] if cmd == "trust" => {
            let (origin, pin) = parse(source)?;
            if args.get(2).is_some_and(|arg| arg == "--signed") {
                let signers = git::signers()?;
                c::confirm(
                    "Trust SSH-signed remote revisions",
                    [
                        format!("{origin:?}"),
                        format!("signers SHA-256: {}", c::sha(&signers)),
                    ],
                )?;
                c::write_record(
                    "remote",
                    &[origin, "signed"],
                    &json!({"signers": STANDARD.encode(signers)}),
                )?;
            } else {
                ensure!(
                    args.len() == 2 && !pin.is_empty(),
                    "remote trust requires SOURCE#COMMIT or SOURCE --signed. See `sec store remote-git trust --help`"
                );
                c::confirm(
                    "Trust this exact Git store revision",
                    [format!("{origin:?}"), pin.clone()],
                )?;
                c::write_record("remote", &[origin, &pin], &json!({"pin": pin}))?;
            }
        }
        [cmd, source, path] if matches!(cmd.as_str(), "fetch" | "update" | "check") => {
            let (origin, pin) = parse(source)?;
            let trust = authorization(origin, &pin)?;
            let path = PathBuf::from(path).canonicalize()
                .with_context(|| format!("resolve snapshot directory {path:?} for {cmd}. Supply an existing private directory"))?;
            platform::require_private_dir(&path)?;
            if cmd == "check" {
                verify(origin, &pin, &trust, &path, false)?;
            } else {
                let previous = c::record::<Value>("remote-head", &origin)?
                    .and_then(|r| r["commit"].as_str().map(str::to_owned));
                let commit = fetch(origin, &pin, &trust, &path, previous.as_deref())?;
                if pin.is_empty() {
                    c::write_record("remote-head", &origin, &json!({"commit": commit}))?;
                }
            }
        }
        _ => {
            return Err(crate::help::invalid_arguments(&[
                "store",
                "remote-git",
                args.first().map_or("", String::as_str),
            ]));
        }
    }
    Ok(0)
}
