use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

pub type Result<T> = std::result::Result<T, String>;

/// Port of the sandbox where the egress proxy listens.
pub const PROXY_PORT: u16 = 3128;
/// Port of the sandbox where the recorder listens (`net.record`).
pub const RECORD_PORT: u16 = 3129;

const RESERVED: [&str; 5] = ["update", "show", "log", "launcher", "help"];

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub run: Run,
    pub fs: Fs,
    #[serde(default)]
    pub net: Net,
    #[serde(default)]
    pub desktop: Desktop,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub launcher: Option<Launcher>,
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Run {
    pub nixpkgs: String,
    #[serde(default)]
    pub packages: Vec<String>,
    /// Build environment, like `nix-shell -p`.
    #[serde(default)]
    pub dev: bool,
    /// What `donjon NAME` runs; a shell when empty.
    #[serde(default)]
    pub command: Vec<String>,
}

/// Menu entry of the sandbox, written by `donjon launcher NAME`.
#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Launcher {
    pub name: String,
    /// Icon name of the theme, or path on the host.
    pub icon: Option<String>,
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Fs {
    pub home: String,
    #[serde(default)]
    pub rw: Vec<String>,
    #[serde(default)]
    pub ro: Vec<String>,
    #[serde(default)]
    pub cow: Vec<String>,
    /// In a writable directory, `.git/config` and `.git/hooks` stay read-only:
    /// the sandbox cannot plant there a command that git would later run on
    /// the host.
    #[serde(default = "yes")]
    pub protect_git: bool,
    /// Run the command under strace and keep the file accesses that failed:
    /// `donjon log --files` shows the hidden paths the programs asked for.
    #[serde(default)]
    pub trace: bool,
}

impl Net {
    /// Whether the sandbox needs the egress proxy at all.
    pub fn any(&self) -> bool {
        !(self.domains.is_empty() && self.host_ports.is_empty() && self.hosts.is_empty())
            || self.log_all
            || self.record
    }

    /// Whether plain TCP connections are sent to the proxy too (preloaded
    /// proxychains-ng): to reach `hosts` on any port, or to log every attempt.
    pub fn preload(&self) -> bool {
        !self.hosts.is_empty() || self.log_all
    }
}

fn yes() -> bool {
    true
}

#[derive(Debug, Deserialize, Clone, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct Net {
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub host_ports: Vec<u16>,
    /// IP addresses reachable on any TCP port.
    #[serde(default)]
    pub hosts: Vec<std::net::IpAddr>,
    /// Log every TCP connection attempt, including those of programs that
    /// ignore the proxy variables. Grants nothing.
    #[serde(default)]
    pub log_all: bool,
    /// Record the content of the HTTPS exchanges: mitmproxy runs in the
    /// sandbox, in front of the proxy. Grants nothing, but the programs of
    /// the sandbox are told to trust its certificate authority.
    #[serde(default)]
    pub record: bool,
}

#[derive(Debug, Deserialize, Clone, PartialEq, Default)]
#[serde(deny_unknown_fields)]
pub struct Desktop {
    #[serde(default)]
    pub gpu: bool,
    #[serde(default)]
    pub wayland: bool,
    #[serde(default)]
    pub x11: bool,
    #[serde(default)]
    pub audio: bool,
    #[serde(default)]
    pub gamepads: bool,
    #[serde(default)]
    pub awake: bool,
}

/// Variables set by donjon: declaring them in `[env]` would shadow a
/// protection (proxy) or break the sandbox.
const RESERVED_ENV: [&str; 9] = [
    "HOME",
    "USER",
    "LOGNAME",
    "PATH",
    "SHELL",
    "DONJON",
    "XDG_RUNTIME_DIR",
    "WAYLAND_DISPLAY",
    "DISPLAY",
];

/// Locations of a sandbox on the host.
pub struct Paths {
    pub config_dir: PathBuf,
    pub toml: PathBuf,
    pub lock: PathBuf,
    pub state: PathBuf,
}

fn env_dir(var: &str, fallback: &str) -> Result<PathBuf> {
    if let Some(v) = std::env::var_os(var).filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(v));
    }
    Ok(home_dir()?.join(fallback))
}

pub fn home_dir() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "HOME is not set".to_string())
}

/// Menu entry of a sandbox on the host.
pub fn desktop_file(name: &str) -> Result<PathBuf> {
    check_name(name)?;
    Ok(env_dir("XDG_DATA_HOME", ".local/share")?
        .join("applications")
        .join(format!("donjon-{name}.desktop")))
}

pub fn config_dir() -> Result<PathBuf> {
    Ok(env_dir("XDG_CONFIG_HOME", ".config")?.join("donjon"))
}

pub fn check_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if !ok {
        return Err(format!(
            "invalid sandbox name: \"{name}\" (letters, digits, - and _)"
        ));
    }
    if RESERVED.contains(&name) {
        return Err(format!("\"{name}\" is a command, not a sandbox name"));
    }
    Ok(())
}

pub fn paths(name: &str) -> Result<Paths> {
    check_name(name)?;
    let config_dir = config_dir()?;
    Ok(Paths {
        toml: config_dir.join(format!("{name}.toml")),
        lock: config_dir.join(format!("{name}.lock")),
        state: env_dir("XDG_STATE_HOME", ".local/state")?
            .join("donjon")
            .join(name),
        config_dir,
    })
}

const KEPT_LOGS: usize = 10;

/// Proxy logs of a sandbox, oldest first. One file per session, named after
/// its start time, so that a second launch does not erase the first.
pub fn logs(state: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(state.join("log"))
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "log"))
        .collect();
    files.sort();
    files
}

/// Where the recordings of a sandbox are kept (`net.record`), one per session,
/// next to the certificate authority of its recorder.
pub fn record_dir(state: &Path) -> PathBuf {
    state.join("record")
}

/// Recording that goes with a session log: same name, in `record_dir`.
pub fn recording(state: &Path, log: &Path) -> PathBuf {
    let stem = log.file_stem().unwrap_or_default();
    record_dir(state).join(stem).with_extension("mitm")
}

/// Where the file traces of a sandbox are kept (`fs.trace`), one per session.
pub fn trace_dir(state: &Path) -> PathBuf {
    state.join("trace")
}

/// File trace that goes with a session log: same name, in `trace_dir`.
pub fn file_trace(state: &Path, log: &Path) -> PathBuf {
    let stem = log.file_stem().unwrap_or_default();
    trace_dir(state).join(stem).with_extension("trace")
}

/// Path of the log of a new session; older logs beyond the last few are
/// removed, with their recordings and file traces.
pub fn new_log(state: &Path) -> Result<PathBuf> {
    let dir = state.join("log");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let old = logs(state);
    for stale in old.iter().take(old.len().saturating_sub(KEPT_LOGS - 1)) {
        let _ = std::fs::remove_file(stale);
        let _ = std::fs::remove_file(recording(state, stale));
        let _ = std::fs::remove_file(file_trace(state, stale));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    Ok(dir.join(format!("{now:011}-{}.log", std::process::id())))
}

pub fn list() -> Result<Vec<String>> {
    let mut names: Vec<String> = match std::fs::read_dir(config_dir()?) {
        Ok(rd) => rd
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                (p.extension()? == "toml").then(|| p.file_stem()?.to_str().map(String::from))?
            })
            .collect(),
        Err(_) => Vec::new(),
    };
    names.sort();
    Ok(names)
}

pub fn parse(text: &str) -> Result<Config> {
    let mut cfg: Config = toml::from_str(text).map_err(|e| e.to_string())?;
    let ref_ok = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
    };
    if !ref_ok(&cfg.run.nixpkgs) {
        return Err(format!(
            "invalid run.nixpkgs: \"{}\" (branch or revision of NixOS/nixpkgs)",
            cfg.run.nixpkgs
        ));
    }
    if let Some(p) = cfg.run.packages.iter().find(|p| p.trim().is_empty()) {
        return Err(format!("run.packages contains an empty entry: \"{p}\""));
    }
    if cfg.run.command.first().is_some_and(|c| c.trim().is_empty()) {
        return Err("run.command starts with an empty entry".into());
    }
    if let Some(l) = &cfg.launcher {
        if cfg.run.command.is_empty() {
            return Err("launcher: set run.command, a menu entry cannot open a shell".into());
        }
        let plain = |s: &str| !s.trim().is_empty() && !s.chars().any(char::is_control);
        if !plain(&l.name) {
            return Err("launcher.name: one line of text".into());
        }
        if l.icon.as_deref().is_some_and(|i| !plain(i)) {
            return Err("launcher.icon: an icon name or a path".into());
        }
    }
    for d in &mut cfg.net.domains {
        *d = d.trim().trim_end_matches('.').to_ascii_lowercase();
        let ok = !d.is_empty()
            && d.split('.').all(|label| {
                !label.is_empty() && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
            });
        if !ok {
            return Err(format!(
                "invalid net.domains: \"{d}\" (a domain name, without port or wildcard; \
                 subdomains are included)"
            ));
        }
    }
    if cfg
        .net
        .host_ports
        .iter()
        .any(|&p| p == 0 || p == PROXY_PORT || p == RECORD_PORT)
    {
        return Err(format!(
            "net.host_ports: 0, {PROXY_PORT} and {RECORD_PORT} (proxy ports in the sandbox) are forbidden"
        ));
    }
    if let Some(ip) = cfg
        .net
        .hosts
        .iter()
        .find(|ip| !crate::proxy::reachable(**ip))
    {
        return Err(format!(
            "net.hosts: {ip} is an address of the host itself (use net.host_ports)"
        ));
    }
    for name in cfg.env.keys() {
        let ok = name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        if !ok {
            return Err(format!("env: invalid variable name \"{name}\""));
        }
        if RESERVED_ENV.contains(&name.as_str()) || name.to_ascii_lowercase().ends_with("_proxy") {
            return Err(format!("env: {name} is set by donjon"));
        }
    }
    Ok(cfg)
}

pub fn load(p: &Paths) -> Result<Config> {
    let text =
        std::fs::read_to_string(&p.toml).map_err(|e| format!("{}: {e}", p.toml.display()))?;
    parse(&text).map_err(|e| format!("{}: {e}", p.toml.display()))
}

/// `~` becomes the host home, a relative path starts from the current directory.
pub fn expand(path: &str, home: &Path, cwd: &Path) -> PathBuf {
    let p = if path == "~" {
        home.to_path_buf()
    } else if let Some(rest) = path.strip_prefix("~/") {
        home.join(rest)
    } else {
        cwd.join(path)
    };
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// Mounts resolved for the launch.
#[derive(Debug)]
pub struct Mounts {
    pub home: PathBuf,
    pub rw: Vec<PathBuf>,
    pub ro: Vec<PathBuf>,
    pub cow: Vec<PathBuf>,
    /// `.git` directories at the root of a writable path, to protect.
    pub git: Vec<PathBuf>,
}

fn real(p: &Path) -> PathBuf {
    p.canonicalize().unwrap_or_else(|_| p.to_path_buf())
}

fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

pub fn mounts(cfg: &Config, p: &Paths, host_home: &Path, cwd: &Path) -> Result<Mounts> {
    let home = expand(&cfg.fs.home, host_home, cwd);
    let resolve = |kind: &str, list: &[String]| -> Result<Vec<PathBuf>> {
        list.iter()
            .map(|s| {
                let path = expand(s, host_home, cwd);
                if path.exists() {
                    Ok(path)
                } else {
                    Err(format!("fs.{kind}: {} does not exist", path.display()))
                }
            })
            .collect()
    };
    let rw = resolve("rw", &cfg.fs.rw)?;
    let git = if cfg.fs.protect_git {
        rw.iter()
            .map(|p| p.join(".git"))
            // A symbolic link would lead outside the declared path.
            .filter(|g| g.symlink_metadata().is_ok_and(|m| m.is_dir()))
            .collect()
    } else {
        Vec::new()
    };
    let m = Mounts {
        rw,
        git,
        ro: resolve("ro", &cfg.fs.ro)?,
        cow: resolve("cow", &cfg.fs.cow)?,
        home,
    };
    if let Some(d) = m.cow.iter().find(|d| !d.is_dir()) {
        return Err(format!("fs.cow: {} is not a directory", d.display()));
    }
    // A sandbox that can write its own config or its lock can grant itself
    // every right on the next launch.
    let (conf, state, host) = (real(&p.config_dir), real(&p.state), real(host_home));
    for w in m.rw.iter().chain([&m.home]) {
        let w = real(w);
        let hit = if host.starts_with(&w) {
            Some(&host)
        } else {
            [&conf, &state].into_iter().find(|g| overlaps(&w, g))
        };
        if let Some(g) = hit {
            return Err(format!(
                "{} would be writable in the sandbox and covers {}: refused",
                w.display(),
                g.display()
            ));
        }
    }
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str = r#"
        [run]
        nixpkgs = "nixos-26.11"
        packages = ["git"]
        [fs]
        home = "~/donjons/t"
        rw = ["."]
        [net]
        domains = ["GitHub.com."]
        host_ports = [8080]
    "#;

    #[test]
    fn parses_and_normalises() {
        let c = parse(OK).unwrap();
        assert_eq!(c.net.domains, ["github.com"]);
        assert_eq!(c.net.host_ports, [8080]);
        assert!(c.fs.ro.is_empty());
    }

    #[test]
    fn net_is_optional_and_closed() {
        let c = parse("[run]\nnixpkgs=\"x\"\n[fs]\nhome=\"/h\"\n").unwrap();
        assert_eq!(c.net, Net::default());
    }

    #[test]
    fn rejects_unknown_keys() {
        assert!(parse(&OK.replace("host_ports", "hostports")).is_err());
        assert!(parse(&format!("{OK}\n[display]\nmode=\"xs\"\n")).is_err());
    }

    #[test]
    fn rejects_bad_values() {
        assert!(parse(&OK.replace("GitHub.com.", "*.github.com")).is_err());
        assert!(parse(&OK.replace("GitHub.com.", "github.com:443")).is_err());
        assert!(parse(&OK.replace("8080", "3128")).is_err());
        assert!(parse(&OK.replace("nixos-26.11", "a b")).is_err());
    }

    #[test]
    fn desktop_and_env() {
        let c = parse(&format!(
            "{OK}\n[desktop]\ngpu = true\n[env]\nFOO = \"~/x\"\n"
        ))
        .unwrap();
        assert!(c.desktop.gpu && !c.desktop.x11 && !c.run.dev);
        assert_eq!(c.env["FOO"], "~/x");
        assert!(parse(&format!("{OK}\n[env]\nPATH = \"/x\"\n")).is_err());
        assert!(parse(&format!("{OK}\n[env]\nhttps_proxy = \"x\"\n")).is_err());
        assert!(parse(&format!("{OK}\n[env]\n\"A B\" = \"x\"\n")).is_err());
        assert!(parse(&format!("{OK}\n[desktop]\nvr = true\n")).is_err());
    }

    #[test]
    fn names() {
        assert!(check_name("llm").is_ok());
        assert!(check_name("update").is_err());
        assert!(check_name("../x").is_err());
        assert!(check_name("").is_err());
    }

    #[test]
    fn expands_paths() {
        let (h, c) = (Path::new("/home/u"), Path::new("/work/p"));
        assert_eq!(expand("~/a", h, c), Path::new("/home/u/a"));
        assert_eq!(expand(".", h, c), Path::new("/work/p"));
        assert_eq!(expand("../q/./r", h, c), Path::new("/work/q/r"));
        assert_eq!(expand("/abs", h, c), Path::new("/abs"));
    }

    #[test]
    fn refuses_writable_home_or_config() {
        let tmp = std::env::temp_dir().join(format!("donjon-test-{}", std::process::id()));
        let host_home = tmp.join("home");
        let conf = host_home.join(".config/donjon");
        let proj = host_home.join("proj");
        std::fs::create_dir_all(&conf).unwrap();
        std::fs::create_dir_all(&proj).unwrap();
        let p = Paths {
            toml: conf.join("t.toml"),
            lock: conf.join("t.lock"),
            state: host_home.join(".local/state/donjon/t"),
            config_dir: conf.clone(),
        };
        let mut c = parse(OK).unwrap();
        assert!(mounts(&c, &p, &host_home, &proj).is_ok());
        assert!(mounts(&c, &p, &host_home, &host_home).is_err());
        assert!(mounts(&c, &p, &host_home, &conf).is_err());
        assert!(mounts(&c, &p, &host_home, Path::new("/")).is_err());
        c.fs.rw = vec!["~/absent".into()];
        assert!(mounts(&c, &p, &host_home, &proj).is_err());
        std::fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn launcher_needs_a_command() {
        let base = "[run]\nnixpkgs=\"x\"\n{cmd}[fs]\nhome=\"/b\"\n[launcher]\nname=\"{name}\"\n";
        let with =
            |cmd: &str, name: &str| parse(&base.replace("{cmd}", cmd).replace("{name}", name));
        assert!(with("", "Game").is_err());
        assert!(with("command=[\"\"]\n", "Game").is_err());
        assert!(with("command=[\"run\"]\n", "a\\nb").is_err());
        let cfg = with("command=[\"run\", \"~/x\"]\n", "Game").unwrap();
        assert_eq!(cfg.run.command, ["run", "~/x"]);
        assert_eq!(cfg.launcher.unwrap().name, "Game");
    }
}
