use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, Result, bail, ensure};
use zeroize::Zeroizing;

use crate::{
    common as c, platform, remote,
    store::{self, Store},
    supervisor,
};

struct Injection {
    mode: String,
    name: String,
    value: String,
    store: Option<Store>,
    alias: Option<String>,
}

impl Injection {
    fn describe(&self) -> String {
        match &self.store {
            Some(source) => format!(
                "{} {}{} from {:?}",
                self.mode,
                if self.name.is_empty() {
                    String::new()
                } else {
                    format!("{}=", self.name)
                },
                format_args!("{:?}", self.value),
                source.origin
            ),
            None => format!("set {}=<literal>", self.name),
        }
    }
}

struct Runner {
    base: Store,
    stores: BTreeMap<String, Store>,
    leases: Vec<File>,
    project_only: bool,
}

impl Runner {
    fn new() -> Result<Self> {
        let base = store::selected()?;
        let project_only = c::on("SEC_STORE_PROJECT_ONLY")
            || store::project()
                .ok()
                .flatten()
                .is_some_and(|root| base.root == root);
        Ok(Self {
            base,
            stores: BTreeMap::new(),
            leases: Vec::new(),
            project_only,
        })
    }

    fn resolve(&mut self, alias: Option<&str>) -> Result<Store> {
        let Some(alias) = alias else {
            return Ok(self.base.clone());
        };
        if let Some(source) = self.stores.get(alias) {
            return Ok(source.clone());
        }
        let source = store::resolve(&self.base, alias, self.project_only)?;
        if source.remote {
            self.leases.push(remote::lease(&source)?);
        }
        self.stores.insert(alias.into(), source.clone());
        Ok(source)
    }

    fn path<'a>(
        &mut self,
        reference: &'a str,
        mutable: bool,
    ) -> Result<(Store, Option<&'a str>, PathBuf)> {
        let direct = Path::new(reference);
        if !mutable
            && (direct.is_absolute() || reference.starts_with("./") || reference.starts_with("../"))
        {
            let path = c::absolute_path(direct)?;
            return Ok((self.base.clone(), None, path));
        }
        let (alias, name) = store::reference(reference)?;
        ensure!(
            !mutable || alias.is_none(),
            "aliased manifests are read-only here. Open the owning store and edit its manifest locally"
        );
        c::managed(name)?;
        let source = self.resolve(alias)?;
        let path = source.root.join("manifests").join(name);
        Ok((source, alias, path))
    }

    fn instruction(
        &mut self,
        mode: &str,
        value: &str,
        primary: Option<(&Store, Option<&str>)>,
    ) -> Result<Injection> {
        if mode == "set" {
            let (name, value) = value
                .split_once('=')
                .context("set expects NAME=VALUE. Check the assignment syntax")?;
            variable(name)?;
            ensure!(
                !value.contains('\0'),
                "literal value for {name:?} contains a NUL byte. Environment variables cannot contain NUL bytes"
            );
            return Ok(Injection {
                mode: mode.into(),
                name: name.into(),
                value: value.into(),
                store: None,
                alias: None,
            });
        }
        let (name, value) = if mode == "env" {
            (Some(""), value)
        } else if let Some((name, value)) = value.split_once('=') {
            variable(name)?;
            (Some(name), value)
        } else if mode == "file" {
            (None, value)
        } else {
            bail!(
                "var expects NAME=ENTRY. Use `--var NAME=ENTRY` on the command line or `var NAME=ENTRY` in a manifest"
            );
        };
        let (alias, name_value) = store::reference(value)?;
        let value = store::entry(name_value)?.to_owned();
        let name = if let Some(name) = name {
            name.to_owned()
        } else {
            let mut name = value
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .to_uppercase()
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect::<String>();
            if name.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                name.insert(0, '_');
            }
            variable(&name)?;
            name
        };
        let (source, alias) = match (alias, primary) {
            (None, Some((source, alias))) => (source.clone(), alias),
            (alias, _) => (self.resolve(alias)?, alias),
        };
        ensure!(
            !primary.is_some_and(|(primary, _)| primary.remote) || !store::is_personal(&source),
            "remote manifests cannot load entries from the personal store. Add a personal manifest explicitly when invoking `sec run`"
        );
        Ok(Injection {
            mode: mode.into(),
            name,
            value,
            store: Some(source),
            alias: alias.map(str::to_owned),
        })
    }

    fn manifest(
        &mut self,
        reference: &str,
        optional: bool,
    ) -> Result<(PathBuf, Option<Vec<Injection>>)> {
        let (source, alias, path) = self
            .path(reference, false)
            .with_context(|| format!("resolve manifest {reference:?}"))?;
        let Some(data) = c::optional(&path, c::CONFIG)? else {
            ensure!(
                optional,
                "manifest {reference:?} is missing at {path:?}. Check the reference and selected store, or list local manifests with `sec run manifest ls`"
            );
            if c::var("SEC_RUN_DEBUG").is_some() {
                eprintln!("sec run: skipping absent optional manifest {reference:?}");
            }
            return Ok((path, None));
        };
        let mut commands = Vec::new();
        let manifest = c::utf8(&data).with_context(|| format!("read manifest {path:?}"))?;
        for (number, line) in manifest.lines().enumerate() {
            let line = line.trim_start();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let location = || {
                format!(
                    "invalid directive in manifest {path:?}, line {}",
                    number + 1
                )
            };
            let (mode, value) = line
                .split_once(char::is_whitespace)
                .context("expected a directive followed by its argument")
                .with_context(location)?;
            let mode = match mode {
                "-e" => "env",
                "-v" => "var",
                "-f" => "file",
                value => value,
            };
            ensure!(
                matches!(mode, "env" | "var" | "file" | "set"),
                "{}. Use env, var, file, or set. See `sec run --help` for syntax",
                location()
            );
            let value = if mode == "set" {
                value.trim_start()
            } else {
                let value = value.trim();
                ensure!(
                    !value.chars().any(char::is_whitespace),
                    "{}. Remove whitespace from the entry reference",
                    location()
                );
                value
            };
            commands.push(
                self.instruction(mode, value, Some((&source, alias)))
                    .with_context(location)?,
            );
            ensure!(
                commands.len() <= 128,
                "manifest {path:?} exceeds 128 directives. Reduce the number of injections"
            );
        }
        Ok((path, Some(commands)))
    }
}

fn variable(name: &str) -> Result<()> {
    let forbidden = [
        "BASH_ENV",
        "ENV",
        "GIT_SSH",
        "GIT_SSH_COMMAND",
        "GIT_CONFIG",
        "IFS",
        "PATH",
        "HOME",
        "SHELL",
        "PYTHONHOME",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONUSERBASE",
        "RUBYLIB",
        "RUBYOPT",
        "NODE_OPTIONS",
        "PERL5LIB",
        "PERL5OPT",
        "PROMPT_COMMAND",
        "SHELLOPTS",
        "SSH_AUTH_SOCK",
        "ZDOTDIR",
        "GCONV_PATH",
        "GLIBC_TUNABLES",
        "LOCPATH",
        "GIT_DIR",
        "GIT_WORK_TREE",
    ];
    ensure!(
        name.as_bytes()
            .first()
            .is_some_and(|c| c.is_ascii_alphabetic() || *c == b'_')
            && name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'),
        "invalid environment variable name. Start with an ASCII letter or underscore and use only ASCII letters, digits, and underscores",
    );
    let normalized = if cfg!(windows) {
        name.to_ascii_uppercase()
    } else {
        name.into()
    };
    ensure!(
        !forbidden.contains(&normalized.as_str())
            && !["SEC_", "LD_", "DYLD_", "GIT_CONFIG_", "XDG_"]
                .iter()
                .any(|prefix| normalized.starts_with(prefix)),
        "environment variable {name:?} is reserved. Use an application-specific variable name",
    );
    Ok(())
}

fn pinned(path: &Path) -> Result<Option<File>> {
    let Some(hash) = c::var("SEC_RUN_EXEC_SHA256") else {
        return Ok(None);
    };
    let hash = hash
        .to_str()
        .context("SEC_RUN_EXEC_SHA256 must contain 64 lowercase hexadecimal characters")?;
    ensure!(
        hash.len() == 64
            && hash
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')),
        "SEC_RUN_EXEC_SHA256 must contain 64 lowercase hexadecimal characters"
    );
    let file = platform::open_trusted(path)?;
    let digest = c::sha(c::bounded(file.try_clone()?, 64 * c::CONFIG)?);
    ensure!(
        digest == hash,
        "executable {path:?} differs from the SHA-256 pin in SEC_RUN_EXEC_SHA256. Verify the executable against its trusted distribution before updating the pin"
    );
    Ok(Some(file))
}

fn manage(runner: &mut Runner, options: &[String]) -> Result<()> {
    let (action, args) = options
        .split_first()
        .ok_or_else(|| crate::help::invalid_arguments(&["run", "manifest"]))?;
    let action = action.as_str();
    match action {
        "ls" | "l" if args.is_empty() => {
            let folder = runner.base.root.join("manifests");
            match c::lines(&folder) {
                Ok(files) => {
                    for (name, _) in files {
                        println!("{name}");
                    }
                }
                Err(error)
                    if error
                        .downcast_ref::<io::Error>()
                        .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
        "edit" | "e" | "rm" | "r" if !args.is_empty() => {
            let editing = matches!(action, "edit" | "e");
            ensure!(
                !editing || args.len() == 1,
                "manifest edit requires exactly one reference. Run `sec run manifest edit --help` for usage"
            );
            for name in args {
                let (_, _, path) = runner.path(name, true)?;
                if editing {
                    platform::create_dirs(path.parent().unwrap())?;
                    let before = c::optional(&path, c::CONFIG)?;
                    let new = c::edit(
                        &path,
                        before.as_deref().unwrap_or_default(),
                        "SEC_RUN_EDITOR",
                        false,
                    )?;
                    platform::atomic_replace(&path, before.as_deref(), &new)?;
                } else {
                    platform::remove_file(&path)?;
                }
            }
        }
        _ => return Err(crate::help::invalid_arguments(&["run", "manifest", action])),
    }
    Ok(())
}

type Values = indexmap::IndexMap<String, Zeroizing<Vec<u8>>>;

fn dotenv(data: &[u8]) -> Result<Values> {
    let mut values = Values::new();
    for (number, line) in data.split(|c| *c == b'\n').enumerate() {
        let location = || format!("invalid environment assignment on line {}", number + 1);
        ensure!(
            !line.contains(&0) && !line.contains(&b'\r'),
            "{}. Save as LF-delimited text without NUL or carriage return bytes",
            location()
        );
        if line.iter().all(u8::is_ascii_whitespace) || line.first() == Some(&b'#') {
            continue;
        }
        let equal = line
            .iter()
            .position(|&byte| byte == b'=')
            .context("expected NAME=VALUE")
            .with_context(location)?;
        let name = c::utf8(&line[..equal]).with_context(location)?;
        variable(name).with_context(location)?;
        values.insert(name.into(), Zeroizing::new(line[equal + 1..].to_vec()));
    }
    Ok(values)
}

fn normalized(name: &str) -> String {
    if cfg!(windows) {
        name.to_ascii_uppercase()
    } else {
        name.to_owned()
    }
}

fn destination(item: &Injection) -> String {
    match &item.alias {
        Some(alias) => format!("{alias}/{}", item.value),
        None => item.value.clone(),
    }
}

fn prepare(plan: &[Injection], runtime: Option<&Path>) -> Result<Values> {
    let mut names = BTreeSet::new();
    let mut paths = BTreeSet::new();
    for item in plan {
        if item.mode != "env" {
            ensure!(
                names.insert(normalized(&item.name)),
                "duplicate injection variable {:?}. Choose a distinct variable for each injection",
                item.name
            );
        }
        if item.mode == "file" {
            let target = normalized(&destination(item));
            ensure!(
                !paths.iter().any(|old: &String| old == &target
                    || old.starts_with(&(target.clone() + "/"))
                    || target.starts_with(&(old.clone() + "/"))),
                "file destination {:?} conflicts with an earlier injection. Check for duplicate or nested file paths",
                destination(item)
            );
            paths.insert(target);
        }
    }
    let mut values = Values::new();
    let mut total = 0;
    let debug = c::var("SEC_RUN_DEBUG").is_some();
    for item in plan {
        if debug {
            eprintln!("sec run: {}", item.describe());
        }
        if item.mode == "set" {
            values.insert(
                item.name.clone(),
                Zeroizing::new(item.value.as_bytes().to_vec()),
            );
            continue;
        }
        let data = store::get(
            item.store.as_ref().unwrap(),
            &item.value,
            if item.mode == "file" {
                c::SECRET
            } else {
                c::CONFIG
            },
        )?;
        total += data.len();
        ensure!(
            total <= 64 * c::CONFIG,
            "injection plan exceeds the total size limit of 64 MiB. Reduce the number or size of the entries"
        );
        match item.mode.as_str() {
            "env" => {
                let decoded = dotenv(&data).with_context(|| {
                    format!(
                        "import environment entry {:?} from store {:?}",
                        item.value,
                        item.store.as_ref().unwrap().root
                    )
                })?;
                for (name, value) in decoded {
                    ensure!(
                        !names.contains(&normalized(&name)),
                        "variable {name:?} from environment entry {:?} is already assigned by an explicit injection. Rename one of the assignments",
                        item.value
                    );
                    if cfg!(windows) {
                        values.retain(|key, _| !key.eq_ignore_ascii_case(&name));
                    }
                    values.insert(name, value);
                }
            }
            "var" => {
                ensure!(
                    !data.contains(&0),
                    "entry {:?} contains a NUL byte and cannot be assigned to {:?}. Use `--file` for binary data",
                    item.value,
                    item.name
                );
                values.insert(item.name.clone(), data);
            }
            "file" => {
                if let Some(runtime) = runtime {
                    let file = runtime.join(destination(item));
                    platform::create_dirs(file.parent().unwrap())?;
                    c::write_new(&file, &data)?;
                    values.insert(
                        item.name.clone(),
                        Zeroizing::new(c::path_string(&file)?.into_bytes()),
                    );
                }
            }
            _ => unreachable!(),
        }
    }
    Ok(values)
}

fn workspace() -> Result<(tempfile::TempDir, File)> {
    let runtime = c::var("SEC_RUN_TMPDIR").or_else(|| c::var("XDG_RUNTIME_DIR"));
    let base = match runtime {
        Some(path) => PathBuf::from(path),
        None if cfg!(windows) => {
            c::base("XDG_RUNTIME_DIR", "", "LOCALAPPDATA")?.join("sec/runtime")
        }
        None if cfg!(target_os = "macos") => env::temp_dir().canonicalize().context("resolve the system temporary directory. Set SEC_RUN_TMPDIR to an existing private directory to override it")?,
        None => bail!("no runtime directory configured. Set SEC_RUN_TMPDIR or XDG_RUNTIME_DIR to an existing directory owned by your account with mode 0700"),
    };
    if cfg!(windows) {
        platform::create_dirs(&base)?;
    }
    platform::require_private_dir(&base).context("check the sec run workspace base. Set SEC_RUN_TMPDIR to an existing private directory if needed")?;
    let folder = base.join("sec-run-workspaces");
    platform::create_dirs(&folder)?;
    platform::require_private_dir(&folder)?;
    let lock_path = folder.join(".lock");
    if c::optional(&lock_path, c::CONFIG)?.is_none() {
        let _ = c::write_new(&lock_path, b"");
    }
    platform::open_identity(&lock_path)?;
    let gate = OpenOptions::new().read(true).write(true).open(&lock_path)?;
    gate.lock()?;
    for existing in fs::read_dir(&folder)? {
        let existing = existing?;
        if !existing.file_name().to_string_lossy().starts_with("run.") {
            continue;
        }
        let path = existing.path();
        if platform::private_dir(&path).is_err() {
            continue;
        }
        if let Ok(lease) = platform::open_identity(&path.join(".lease"))
            && lease.try_lock().is_ok()
        {
            #[cfg(windows)]
            drop(lease);
            fs::remove_dir_all(path)?;
        }
    }
    let temp = tempfile::Builder::new()
        .prefix("run.")
        .tempdir_in(&folder)
        .with_context(|| format!("create a private execution workspace in {folder:?}"))?;
    platform::require_private_dir(temp.path())?;
    let lease = temp.path().join(".lease");
    c::write_new(&lease, b"")?;
    let lease = OpenOptions::new().read(true).write(true).open(lease)?;
    lease.lock()?;
    Ok((temp, lease))
}

fn environment(value: &[u8]) -> Result<OsString> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        Ok(OsString::from_vec(value.to_vec()))
    }
    #[cfg(windows)]
    {
        Ok(c::utf8(value)?.into())
    }
}

pub fn cli(args: &[String]) -> Result<i32> {
    if args
        .first()
        .is_some_and(|first| matches!(first.as_str(), "--version" | "-V" | "version"))
    {
        println!("sec-run {}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }
    let split = args.iter().position(|arg| arg == "--");
    let (options, command) = split.map_or((args, &[][..]), |split| {
        (&args[..split], &args[split + 1..])
    });
    ensure!(
        split.is_none() || !command.is_empty(),
        "missing command after --. Provide an executable and its arguments after --, or omit -- to preview the injection plan"
    );
    let mut runner = Runner::new()?;
    if options
        .first()
        .is_some_and(|first| matches!(first.as_str(), "manifest" | "m"))
    {
        ensure!(
            command.is_empty(),
            "manifest commands take a manifest reference. Omit -- COMMAND"
        );
        manage(&mut runner, &options[1..])?;
        return Ok(0);
    }
    let mut output = None;
    let mut plan = Vec::new();
    let mut manifest_refs = Vec::new();
    let mut options = options.iter().map(String::as_str).enumerate();
    while let Some((index, option)) = options.next() {
        let mode = match option {
            "--print" | "--env-only" => {
                ensure!(output.replace(option).is_none(), "use only one output mode");
                continue;
            }
            "-m" | "--manifest" | "-M" | "--optional-manifest" => {
                let (_, name) = options.next().with_context(|| {
                    format!("{option} requires a manifest reference. See `sec run --help`")
                })?;
                let (path, found) =
                    runner.manifest(name, matches!(option, "-M" | "--optional-manifest"))?;
                manifest_refs.push((name, path, found.is_some()));
                plan.extend(found.into_iter().flatten());
                continue;
            }
            "-e" | "--env" => "env",
            "-v" | "--var" => "var",
            "-s" | "--set" => "set",
            "-f" | "--file" => "file",
            _ => bail!(
                "unexpected argument {} to `sec run`. Check the injection options and put the command after --. See `sec run --help`",
                index + 1
            ),
        };
        let (_, value) = options
            .next()
            .with_context(|| format!("{option} requires an argument. See `sec run --help`"))?;
        plan.push(
            runner
                .instruction(mode, value, None)
                .with_context(|| format!("invalid argument to {option}"))?,
        );
    }
    ensure!(
        !manifest_refs.is_empty() || !plan.is_empty(),
        "specify at least one injection or manifest. Use `-m REF` to load a manifest or see `sec run --help` for individual entries"
    );
    ensure!(plan.len() <= 128, "injection plan exceeds 128 directives");
    if output.is_none() && command.is_empty() {
        let values = prepare(&plan, None)?;
        println!("Store: {:?}", runner.base.root);
        for (name, path, present) in manifest_refs {
            let status = if present { "" } else { " (absent, optional)" };
            println!("Manifest {name:?}: {path:?}{status}");
        }
        for item in &plan {
            println!("{}", item.describe());
            if item.mode == "file" {
                println!("  {}=<SEC_RUN_DIR>/{}", item.name, destination(item));
            }
            if item.mode == "var" {
                let value = &values[&item.name];
                if value.ends_with(b"\r\n") {
                    println!("  {} ends with CRLF", item.name);
                } else if value.ends_with(b"\n") {
                    println!("  {} ends with LF", item.name);
                }
            }
        }
        if !values.is_empty() {
            println!(
                "Environment: {}",
                values.keys().cloned().collect::<Vec<_>>().join(", ")
            );
        }
        return Ok(0);
    }
    ensure!(
        output.is_none() || command.is_empty(),
        "output modes cannot be combined with a command"
    );
    if let Some(mode) = output {
        ensure!(
            mode != "--env-only" || !plan.iter().any(|item| item.mode == "file"),
            "--env-only does not accept file entries"
        );
        let env = prepare(&plan, None)?;
        let mut stdout = io::stdout().lock();
        for (name, value) in env {
            write!(stdout, "{name}=")?;
            stdout.write_all(&value)?;
            stdout.write_all(b"\n")?;
        }
        if mode == "--print" {
            for item in &plan {
                if item.mode == "file" {
                    writeln!(stdout, "{}=<SEC_RUN_DIR>/{}", item.name, destination(item))?;
                }
            }
            writeln!(stdout, "SEC_RUN_DIR=<temporary directory>")?;
        }
        return Ok(0);
    }
    let first = &command[0];
    let target = which::which(first)
        .with_context(|| format!("sec run could not find executable {first:?}. Install it, add it to PATH, or supply an executable path after --"))?
        .canonicalize().with_context(|| format!("resolve executable {first:?}"))?;
    let program = c::path_string(&target)?;
    pinned(&target)?;
    let (workspace, lease) = workspace()?;
    let runtime = workspace.path().join("files");
    platform::create_dirs(&runtime)?;
    let env = prepare(&plan, Some(&runtime))?;
    let executable = pinned(&target)?;
    let mut child = Command::new(supervisor::program(&program, executable.as_ref()));
    child
        .args(&command[1..])
        .env("SEC_STORE_DIR", &runner.base.root)
        .env("SEC_RUN_DIR", &runtime);
    #[cfg(unix)]
    std::os::unix::process::CommandExt::arg0(&mut child, &command[0]);
    for (name, value) in env {
        let value = environment(&value).with_context(|| format!("environment variable {name:?} requires a UTF-8 value on Windows. Use `--file` for binary data"))?;
        child.env(name, value);
    }
    let result = supervisor::spawn(&mut child, &lease, executable.as_ref())
        .with_context(|| format!("execute {target:?} with the prepared sec run workspace"));
    drop(lease);
    drop(workspace);
    result
}
