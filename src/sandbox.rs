use crate::config::{Config, Mounts, Paths, Result, PROXY_PORT, RECORD_PORT};
use crate::lock::Lock;
use crate::proxy::{self, Policy};
use std::collections::BTreeMap;
use std::fs::File;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

const BOX_RUN: &str = "/run/donjon";
const WRAPPERS: &str = "/run/wrappers/bin";

fn bwrap_program() -> String {
    std::env::var("DONJON_BWRAP")
        .ok()
        .filter(|v| !v.is_empty())
        .or_else(|| option_env!("DONJON_BWRAP").map(String::from))
        .unwrap_or_else(|| "bwrap".into())
}

fn host_runtime() -> Result<PathBuf> {
    std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| "XDG_RUNTIME_DIR is not set".to_string())
}

/// Without this kernel protection, a program in the sandbox can inject
/// keystrokes into the host terminal (TIOCSTI): the controlling terminal is
/// then detached, at the cost of job control in the shell.
fn needs_new_session() -> bool {
    std::fs::read_to_string("/proc/sys/dev/tty/legacy_tiocsti")
        .map(|v| v.trim() != "0")
        .unwrap_or(true)
}

fn s(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

pub struct Launch<'a> {
    pub name: &'a str,
    pub cfg: &'a Config,
    pub lock: &'a Lock,
    pub mounts: &'a Mounts,
    pub host_home: &'a Path,
    pub cwd: &'a Path,
    pub command: &'a [String],
    pub dev_env: &'a BTreeMap<String, String>,
}

/// What the host lends to the sandbox, collected at launch.
#[derive(Default)]
pub struct Host {
    pub rt: PathBuf,
    pub exe: PathBuf,
    pub user: String,
    pub uid: u32,
    pub new_session: bool,
    /// Devices exposed as is (GPU, gamepads).
    pub dev_binds: Vec<PathBuf>,
    /// Host paths read-only, at the same place (drivers, /sys).
    pub ro_binds: Vec<PathBuf>,
    /// Host sockets and their place in the sandbox (Wayland, X, sound).
    pub sockets: Vec<(PathBuf, String)>,
    pub env: Vec<(String, String)>,
    /// Descriptors to keep open while the sandbox runs.
    pub keep: Vec<std::os::fd::OwnedFd>,
    /// With `net.record`: the host directory of the recordings and the file
    /// name of this session.
    pub record: Option<(PathBuf, String)>,
    /// With `fs.trace`: the host directory of the file traces and the file
    /// name of this session.
    pub trace: Option<(PathBuf, String)>,
}

fn existing(paths: &[&str]) -> Vec<PathBuf> {
    paths
        .iter()
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .collect()
}

/// Gamepads: the devices udev tags as joystick, with their js and hidraw
/// nodes. Keyboards and mice stay out of the sandbox.
fn gamepads() -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/dev/input") else {
        return out;
    };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("event") {
            continue;
        }
        let Ok(md) = entry.metadata() else { continue };
        let dev = md.rdev();
        let major = ((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff);
        let minor = (dev & 0xff) | ((dev >> 12) & !0xff);
        let tagged = std::fs::read_to_string(format!("/run/udev/data/c{major}:{minor}"))
            .is_ok_and(|d| d.lines().any(|l| l == "E:ID_INPUT_JOYSTICK=1"));
        if !tagged {
            continue;
        }
        out.push(entry.path());
        let sys = format!("/sys/class/input/{name}/device");
        let nodes = |dir: String, prefix: &str, dev_dir: &str| -> Vec<PathBuf> {
            std::fs::read_dir(dir)
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with(prefix))
                .map(|n| Path::new(dev_dir).join(n))
                .filter(|p| p.exists())
                .collect()
        };
        out.extend(nodes(sys.clone(), "js", "/dev/input"));
        out.extend(nodes(format!("{sys}/device/hidraw"), "hidraw", "/dev"));
    }
    out.sort();
    out.dedup();
    out
}

/// A display left behind by a server that was killed is not older than this
/// when its files are removed: a server that is starting has a lock before
/// it listens.
const STALE_DISPLAY: std::time::Duration = std::time::Duration::from_secs(30);
/// Past this display number the search gives up rather than turn for ever.
const LAST_DISPLAY: u32 = 250;

/// Whether display `n` can be taken, under `tmp` (`/tmp`). A server killed
/// with its sandbox leaves its socket and its lock: they are removed, so
/// that the numbers do not run away until the next reboot.
fn display_free(tmp: &Path, n: u32, stale_after: std::time::Duration) -> bool {
    let sock = tmp.join(format!(".X11-unix/X{n}"));
    let lock = tmp.join(format!(".X{n}-lock"));
    if std::os::unix::net::UnixStream::connect(&sock).is_ok() {
        return false;
    }
    // Both files are judged before either is removed: a display that stays
    // taken must keep its lock, and a server that is starting holds one
    // before it listens.
    let stale = |p: &Path| match std::fs::symlink_metadata(p) {
        Err(_) => true,
        Ok(md) => md
            .modified()
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age >= stale_after),
    };
    if !stale(&lock) || !stale(&sock) {
        return false;
    }
    let _ = std::fs::remove_file(&lock);
    let _ = std::fs::remove_file(&sock);
    // Under a sticky /tmp the files of another user cannot be removed.
    !lock.exists() && !sock.exists()
}

/// X server reserved for the sandbox: its windows are displayed through
/// Wayland, and the X server of the host (keyboard, clipboard of other apps)
/// stays out of reach.
///
/// It runs under bwrap, in a PID namespace tied to this process: however
/// donjon ends, killed included, the server and Xwayland end with it.
fn start_x(env: &str) -> Result<(Child, u32)> {
    let n = (50..LAST_DISPLAY)
        .find(|n| display_free(Path::new("/tmp"), *n, STALE_DISPLAY))
        .ok_or("no free display number for the X server of the sandbox")?;
    let program = format!("{env}/bin/xwayland-satellite");
    let bwrap = bwrap_program();
    // Not a sandbox: the server needs the whole system. What this bwrap is
    // for is the PID namespace that ends with donjon.
    let mut child = Command::new(&bwrap)
        .args(["--dev-bind", "/", "/", "--proc", "/proc"])
        .args(["--unshare-pid", "--die-with-parent", "--", &program])
        .arg(format!(":{n}"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{bwrap}: {e}"))?;
    let sock = format!("/tmp/.X11-unix/X{n}");
    for _ in 0..50 {
        if std::fs::metadata(&sock).is_ok_and(|m| m.file_type().is_socket()) {
            return Ok((child, n));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    Err("the X server of the sandbox (xwayland-satellite) did not start".into())
}

fn gather(l: &Launch, rt: PathBuf) -> Result<(Host, Option<Child>)> {
    let d = &l.cfg.desktop;
    let me = std::fs::metadata("/proc/self").map_err(|e| e.to_string())?;
    let mut h = Host {
        rt,
        exe: std::env::current_exe().map_err(|e| e.to_string())?,
        user: std::env::var("USER").unwrap_or_else(|_| "user".into()),
        uid: me.uid(),
        new_session: needs_new_session(),
        ..Host::default()
    };
    let box_rt = format!("/run/user/{}", h.uid);
    let mut x = None;
    if d.gpu {
        h.dev_binds.extend(existing(&["/dev/dri"]));
        h.dev_binds.extend(
            std::fs::read_dir("/dev")
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.to_string_lossy().starts_with("/dev/nvidia")),
        );
        // Drivers enumerate the cards through /sys; on NixOS they live in
        // /run/opengl-driver.
        h.ro_binds.extend(existing(&[
            "/sys/block",
            "/sys/bus",
            "/sys/class",
            "/sys/dev",
            "/sys/devices",
            "/run/opengl-driver",
            "/run/opengl-driver-32",
        ]));
    }
    if d.wayland || d.x11 {
        let display = std::env::var("WAYLAND_DISPLAY")
            .ok()
            .filter(|v| !v.is_empty())
            .ok_or("desktop: no Wayland session on the host (WAYLAND_DISPLAY)")?;
        if d.wayland {
            let sock = h.rt.join("wayland.sock");
            h.keep
                .push(crate::wayland::restricted_socket(&sock, l.name)?);
            h.sockets.push((sock, format!("{box_rt}/{display}")));
            h.env.push(("WAYLAND_DISPLAY".into(), display));
            h.env.push(("XDG_SESSION_TYPE".into(), "wayland".into()));
        }
    }
    if d.x11 {
        let (child, n) = start_x(&l.lock.env)?;
        let sock = format!("/tmp/.X11-unix/X{n}");
        h.sockets.push((PathBuf::from(&sock), sock));
        h.env.push(("DISPLAY".into(), format!(":{n}")));
        x = Some(child);
    }
    if d.audio {
        let host_rt = host_runtime()?;
        for rel in ["pipewire-0", "pulse/native"] {
            let sock = host_rt.join(rel);
            if sock.exists() {
                h.sockets.push((sock, format!("{box_rt}/{rel}")));
            }
        }
    }
    if d.gamepads {
        let pads = gamepads();
        if pads.is_empty() {
            eprintln!("donjon: no gamepad detected (turn it on before launch)");
        }
        h.dev_binds.extend(pads);
        h.ro_binds.extend(existing(&["/run/udev"]));
    }
    Ok((h, x))
}

/// Arguments of bwrap. Anything not listed here does not exist in the sandbox.
pub fn arguments(l: &Launch, h: &Host) -> Vec<String> {
    let env = &l.lock.env;
    let home = s(l.host_home);
    let networked = l.cfg.net.any();
    let box_rt = format!("/run/user/{}", h.uid);
    let mut a: Vec<String> = Vec::new();
    let mut add = |items: &[&str]| a.extend(items.iter().map(|i| i.to_string()));

    add(&["--unshare-all", "--die-with-parent", "--clearenv"]);
    if h.new_session {
        add(&["--new-session"]);
    }
    add(&["--hostname", &format!("donjon-{}", l.name)]);
    add(&["--ro-bind", "/nix/store", "/nix/store"]);
    add(&[
        "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--tmpfs", "/run",
    ]);
    add(&["--perms", "0700", "--dir", &box_rt]);
    for f in ["passwd", "group", "hosts"] {
        add(&["--ro-bind", &s(&h.rt.join(f)), &format!("/etc/{f}")]);
    }
    add(&["--symlink", &format!("{env}/etc/ssl"), "/etc/ssl"]);
    if l.cfg.desktop.wayland || l.cfg.desktop.x11 {
        add(&["--symlink", &format!("{env}/etc/fonts"), "/etc/fonts"]);
    }
    add(&["--symlink", &format!("{env}/bin/sh"), "/bin/sh"]);
    add(&["--symlink", &format!("{env}/bin/env"), "/usr/bin/env"]);
    // donjon itself, in the sandbox: network bridge and fake systemd-run. On
    // NixOS, /run/wrappers/bin comes first in the PATH, including in FHS
    // environments (steam-run).
    let me = format!("{BOX_RUN}/donjon");
    add(&["--ro-bind", &s(&h.exe), &me]);
    add(&[
        "--symlink",
        &me,
        &format!("{WRAPPERS}/{}", crate::shim::NAME),
    ]);
    for p in &h.ro_binds {
        add(&["--ro-bind", &s(p), &s(p)]);
    }
    for p in &h.dev_binds {
        add(&["--dev-bind", &s(p), &s(p)]);
    }
    for (src, dest) in &h.sockets {
        add(&["--ro-bind", &s(src), dest]);
    }

    add(&["--bind", &s(&l.mounts.home), &home]);
    // Parents first: the most specific declaration wins, a read-only path
    // stays protected under a writable parent.
    enum Kind {
        Ro,
        Cow,
        Rw,
    }
    let m = l.mounts;
    let mut declared: Vec<(&PathBuf, Kind)> = (m.ro.iter().map(|p| (p, Kind::Ro)))
        .chain(m.cow.iter().map(|p| (p, Kind::Cow)))
        .chain(m.rw.iter().map(|p| (p, Kind::Rw)))
        .collect();
    declared.sort_by_key(|(p, _)| p.components().count());
    for (p, kind) in declared {
        match kind {
            Kind::Ro => add(&["--ro-bind", &s(p), &s(p)]),
            Kind::Cow => add(&["--overlay-src", &s(p), "--tmp-overlay", &s(p)]),
            Kind::Rw => add(&["--bind", &s(p), &s(p)]),
        }
    }
    for g in &l.mounts.git {
        // `.git` becomes a mount point: it can no longer be renamed to escape
        // the two read-only mounts it contains.
        add(&["--bind", &s(g), &s(g)]);
        for f in ["config", "hooks"] {
            let p = g.join(f);
            if p.exists() {
                add(&["--ro-bind", &s(&p), &s(&p)]);
            }
        }
    }

    let exposed = l.mounts.rw.iter().chain(&l.mounts.ro).chain(&l.mounts.cow);
    let workdir = if exposed.into_iter().any(|m| l.cwd.starts_with(m)) {
        s(l.cwd)
    } else {
        home.clone()
    };
    add(&["--chdir", &workdir]);

    // Declared variables first, those of donjon next: no declaration can
    // shadow the proxy or the PATH of the sandbox.
    for (k, v) in l.dev_env.iter().filter(|(k, _)| *k != "PATH") {
        add(&["--setenv", k, v]);
    }
    for (k, v) in &l.cfg.env {
        let value = match v.strip_prefix("~/") {
            Some(rest) => format!("{home}/{rest}"),
            None => v.clone(),
        };
        add(&["--setenv", k, &value]);
    }
    let path = match l.dev_env.get("PATH") {
        Some(dev) => format!("{WRAPPERS}:{dev}:{env}/bin"),
        None => format!("{WRAPPERS}:{env}/bin"),
    };
    if !l.dev_env.is_empty() {
        // The nixpkgs compiler wrappers require this variable.
        add(&["--setenv", "NIX_BUILD_TOP", "/tmp"]);
    }
    let ca = format!("{env}/etc/ssl/certs/ca-bundle.crt");
    let prompt = format!("[donjon {}] \\w \\$ ", l.name);
    for (k, v) in [
        ("HOME", home.as_str()),
        ("USER", h.user.as_str()),
        ("LOGNAME", h.user.as_str()),
        ("PATH", &path),
        ("SHELL", &format!("{env}/bin/bash")),
        ("LANG", "C.UTF-8"),
        ("SSL_CERT_FILE", &ca),
        ("NIX_SSL_CERT_FILE", &ca),
        ("XDG_RUNTIME_DIR", &box_rt),
        ("DONJON", l.name),
        ("PS1", &prompt),
    ] {
        add(&["--setenv", k, v]);
    }
    for (k, v) in &h.env {
        add(&["--setenv", k, v]);
    }
    for k in ["TERM", "COLORTERM"] {
        if let Ok(v) = std::env::var(k) {
            add(&["--setenv", k, &v]);
        }
    }

    let shell = [format!("{env}/bin/bash")];
    // With a file trace, strace runs the command and hands its output to
    // donjon, in the sandbox, which reduces it as it comes.
    let tracer = match &h.trace {
        Some((dir, file)) => {
            let trace_dir = format!("{BOX_RUN}/trace");
            add(&["--bind", &s(dir), &trace_dir]);
            crate::trace::strace(&me, &format!("{trace_dir}/{file}"))
        }
        None => Vec::new(),
    };
    let command: Vec<&str> = tracer
        .iter()
        .chain(if l.command.is_empty() {
            &shell[..]
        } else {
            l.command
        })
        .map(String::as_str)
        .collect();
    if networked {
        // With a recorder, the programs talk to it; it talks to the proxy.
        let record = h.record.as_ref();
        let port = if record.is_some() {
            RECORD_PORT
        } else {
            PROXY_PORT
        };
        let proxy_url = format!("http://127.0.0.1:{port}");
        for k in [
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
            "ALL_PROXY",
            "all_proxy",
        ] {
            add(&["--setenv", k, &proxy_url]);
        }
        for k in ["NO_PROXY", "no_proxy"] {
            add(&["--setenv", k, "127.0.0.1,localhost"]);
        }
        if l.cfg.net.preload() {
            let conf = format!("{BOX_RUN}/proxychains.conf");
            add(&["--ro-bind", &s(&h.rt.join("proxychains.conf")), &conf]);
            add(&["--setenv", "PROXYCHAINS_CONF_FILE", &conf]);
            add(&["--setenv", "PROXYCHAINS_QUIET_MODE", "1"]);
            add(&[
                "--setenv",
                "LD_PRELOAD",
                &format!("{env}/lib/libproxychains4.so"),
            ]);
        }
        let sock = format!("{BOX_RUN}/proxy.sock");
        add(&["--ro-bind", &s(&h.rt.join("proxy.sock")), &sock]);
        let record_dir = format!("{BOX_RUN}/record");
        if let Some((dir, _)) = record {
            add(&["--bind", &s(dir), &record_dir]);
            // The only certificates the programs will see are the recorder's.
            let authority = format!("{record_dir}/{}", crate::bridge::AUTHORITY);
            for k in [
                "SSL_CERT_FILE",
                "NIX_SSL_CERT_FILE",
                "CURL_CA_BUNDLE",
                "REQUESTS_CA_BUNDLE",
                "GIT_SSL_CAINFO",
                "NODE_EXTRA_CA_CERTS",
            ] {
                add(&["--setenv", k, &authority]);
            }
        }
        add(&["--", &me, "__bridge", &sock, &PROXY_PORT.to_string()]);
        for p in &l.cfg.net.host_ports {
            add(&[&p.to_string()]);
        }
        if let Some((_, file)) = record {
            // The recorder checks the real servers against the usual bundle.
            add(&["--record", &format!("{record_dir}/{file}"), &ca]);
        }
    }
    add(&["--"]);
    add(&command);
    a
}

pub fn run(l: &Launch, p: &Paths) -> Result<i32> {
    std::fs::create_dir_all(&l.mounts.home)
        .map_err(|e| format!("{}: {e}", l.mounts.home.display()))?;
    std::fs::create_dir_all(&p.state).map_err(|e| format!("{}: {e}", p.state.display()))?;
    for g in &l.mounts.git {
        // A missing directory cannot be protected: the sandbox would create it.
        let _ = std::fs::create_dir(g.join("hooks"));
    }
    let rt = host_runtime()?
        .join("donjon")
        .join(format!("{}-{}", l.name, std::process::id()));
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&rt)
        .map_err(|e| format!("{}: {e}", rt.display()))?;
    let mut x = None;
    let result = run_in(l, p, &rt, &mut x);
    if let Some(mut child) = x {
        let _ = child.kill();
        let _ = child.wait();
    }
    let _ = std::fs::remove_dir_all(&rt);
    result
}

fn run_in(l: &Launch, p: &Paths, rt: &Path, x: &mut Option<Child>) -> Result<i32> {
    let (mut h, child) = gather(l, rt.to_path_buf())?;
    *x = child;
    let gid = std::fs::metadata("/proc/self")
        .map_err(|e| e.to_string())?
        .gid();
    let (user, uid, home) = (&h.user, h.uid, l.host_home.display());
    let write = |f: &str, body: String| {
        std::fs::write(rt.join(f), body).map_err(|e| format!("{}/{f}: {e}", rt.display()))
    };
    write("passwd", format!("{user}:x:{uid}:{gid}::{home}:/bin/sh\n"))?;
    write("group", format!("{user}:x:{gid}:\n"))?;
    write("hosts", "127.0.0.1 localhost\n::1 localhost\n".into())?;
    write("proxychains.conf", proxychains_conf())?;

    let net = &l.cfg.net;
    let private_dir = |dir: &Path| {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))
    };
    let mut session = None;
    // A session has a log as soon as there is something to write in it.
    if net.any() || l.cfg.fs.trace {
        let log_path = crate::config::new_log(&p.state)?;
        let log = proxy::open_log(
            File::create(&log_path).map_err(|e| format!("{}: {e}", log_path.display()))?,
        );
        proxy::note(&log, &format!("START {}", printable(l.command)));
        if l.cfg.fs.trace {
            let dir = crate::config::trace_dir(&p.state);
            private_dir(&dir)?;
            let file = crate::config::file_trace(&p.state, &log_path);
            let name = file.file_name().unwrap_or_default().to_string_lossy();
            h.trace = Some((dir, name.into_owned()));
        }
        session = Some((log, log_path));
    }
    if let Some((log, log_path)) = session.as_ref().filter(|_| net.any()) {
        let sock = rt.join("proxy.sock");
        let listener = UnixListener::bind(&sock).map_err(|e| format!("{}: {e}", sock.display()))?;
        if net.record {
            // Recordings hold passwords and tokens in the clear.
            let dir = crate::config::record_dir(&p.state);
            private_dir(&dir)?;
            let file = crate::config::recording(&p.state, log_path);
            let name = file.file_name().unwrap_or_default().to_string_lossy();
            h.record = Some((dir, name.into_owned()));
        }
        proxy::serve(
            listener,
            Policy {
                domains: net.domains.clone(),
                host_ports: net.host_ports.clone(),
                hosts: net.hosts.clone(),
            },
            log.clone(),
        );
    }

    let args = arguments(l, &h);
    let bwrap = bwrap_program();
    // The sleep inhibitor is taken on the host side: the sandbox has no bus.
    let mut cmd = if l.cfg.desktop.awake {
        let mut c = Command::new("systemd-inhibit");
        c.args(["--what=idle:sleep", "--who", &format!("donjon {}", l.name)])
            .args(["--why", "sandbox running", &bwrap]);
        c
    } else {
        Command::new(&bwrap)
    };
    let status = cmd
        .args(&args)
        .status()
        .map_err(|e| format!("{bwrap}: {e}"))?;
    let code = status.code().unwrap_or(1);
    if let Some((log, _)) = &session {
        proxy::note(log, &format!("END {code}"));
    }
    Ok(code)
}

/// Configuration of proxychains-ng, which carries the connections that ignore
/// the proxy variables. It always points at the policy proxy, never at the
/// recorder: the recorder is an HTTP proxy, not a TCP relay, and raw
/// connections (`net.hosts`, on any port) would not survive it. They are
/// logged, but not recorded.
fn proxychains_conf() -> String {
    format!(
        "strict_chain\nquiet_mode\nproxy_dns\nlocalnet 127.0.0.0/255.0.0.0\n\
         [ProxyList]\nhttp 127.0.0.1 {PROXY_PORT}\n"
    )
}

/// The command of a session, for its log: one line, without anything a
/// terminal would interpret. A line cut short ends in `…`.
fn printable(command: &[String]) -> String {
    if command.is_empty() {
        return "shell".into();
    }
    let line: String = command
        .join(" ")
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    match line.char_indices().nth(200) {
        Some((i, _)) => format!("{}…", &line[..i]),
        None => line,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;

    fn launch_args(extra: &str, cwd: &str, command: &[String], host: Host) -> Vec<String> {
        let cfg = config::parse(&format!(
            "[run]\nnixpkgs=\"x\"\n[fs]\nhome=\"/boxes/t\"\n{extra}"
        ))
        .unwrap();
        let lock = Lock {
            nixpkgs: "x".into(),
            packages: vec![],
            dev: false,
            rev: "r".into(),
            nar_hash: "h".into(),
            env: "/nix/store/env".into(),
        };
        let mounts = Mounts {
            home: "/boxes/t".into(),
            rw: vec!["/work/p".into()],
            ro: vec!["/data".into()],
            cow: vec![],
            git: vec![],
        };
        let dev_env = BTreeMap::from([
            ("PATH".to_string(), "/nix/store/gcc/bin".to_string()),
            ("NIX_CFLAGS_COMPILE".to_string(), "-O2".to_string()),
        ]);
        let none = BTreeMap::new();
        let l = Launch {
            name: "t",
            cfg: &cfg,
            lock: &lock,
            mounts: &mounts,
            host_home: Path::new("/home/u"),
            cwd: Path::new(cwd),
            command,
            dev_env: if extra.contains("dev-on") {
                &dev_env
            } else {
                &none
            },
        };
        arguments(&l, &host)
    }

    fn host() -> Host {
        Host {
            rt: "/rt".into(),
            exe: "/exe".into(),
            user: "u".into(),
            uid: 1000,
            ..Host::default()
        }
    }

    fn has(a: &[String], seq: &[&str]) -> bool {
        a.windows(seq.len()).any(|w| w == seq)
    }

    #[test]
    fn git_metadata_is_bound_read_only_after_the_writable_path() {
        let cfg = config::parse("[run]\nnixpkgs=\"x\"\n[fs]\nhome=\"/boxes/t\"").unwrap();
        let lock = Lock {
            nixpkgs: "x".into(),
            packages: vec![],
            dev: false,
            rev: "r".into(),
            nar_hash: "h".into(),
            env: "/nix/store/env".into(),
        };
        let dir = std::env::temp_dir().join(format!("donjon-test-git-{}", std::process::id()));
        let git = dir.join(".git");
        std::fs::create_dir_all(git.join("hooks")).unwrap();
        std::fs::write(git.join("config"), "").unwrap();
        let mounts = Mounts {
            home: "/boxes/t".into(),
            rw: vec![dir.clone()],
            ro: vec![],
            cow: vec![],
            git: vec![git.clone()],
        };
        let none = BTreeMap::new();
        let a = arguments(
            &Launch {
                name: "t",
                cfg: &cfg,
                lock: &lock,
                mounts: &mounts,
                host_home: Path::new("/home/u"),
                cwd: &dir,
                command: &[],
                dev_env: &none,
            },
            &Host::default(),
        );
        let _ = std::fs::remove_dir_all(&dir);
        let at = |items: &[&str]| a.windows(items.len()).position(|w| w == items).unwrap();
        let (d, g) = (s(&dir), s(&git));
        let project = at(&["--bind", &d, &d]);
        let own = at(&["--bind", &g, &g]);
        let config = at(&[
            "--ro-bind",
            &s(&git.join("config")),
            &s(&git.join("config")),
        ]);
        let hooks = at(&["--ro-bind", &s(&git.join("hooks")), &s(&git.join("hooks"))]);
        assert!(project < own && own < config && own < hooks);
    }

    #[test]
    fn a_display_left_by_a_killed_server_is_taken_back() {
        use std::time::{Duration, SystemTime};
        let tmp = std::env::temp_dir().join(format!("donjon-x-{}", std::process::id()));
        std::fs::create_dir_all(tmp.join(".X11-unix")).unwrap();
        let stale = Duration::from_secs(30);
        let files = |n: u32| {
            (
                tmp.join(format!(".X11-unix/X{n}")),
                tmp.join(format!(".X{n}-lock")),
            )
        };
        let age = |p: &Path, secs: u64| {
            let f = File::options().write(true).open(p).unwrap();
            f.set_modified(SystemTime::now() - Duration::from_secs(secs))
                .unwrap();
        };

        // Nothing there.
        assert!(display_free(&tmp, 50, stale));

        // A server that answers.
        let (sock, lock) = files(51);
        let _listener = UnixListener::bind(&sock).unwrap();
        std::fs::write(&lock, "1\n").unwrap();
        age(&lock, 600);
        assert!(!display_free(&tmp, 51, stale));
        assert!(lock.exists());

        // A server that is starting: a fresh lock, nothing listening yet.
        let (_, lock) = files(52);
        std::fs::write(&lock, "1\n").unwrap();
        assert!(!display_free(&tmp, 52, stale));
        assert!(lock.exists());

        // An old lock beside a socket that is not old enough: the display
        // stays taken, and it keeps its lock.
        let (sock, lock) = files(54);
        drop(UnixListener::bind(&sock).unwrap());
        std::fs::write(&lock, "1\n").unwrap();
        age(&lock, 600);
        assert!(!display_free(&tmp, 54, stale));
        assert!(lock.exists() && sock.exists());

        // Left by a killed server: a dead socket and its lock, old enough.
        let (sock, lock) = files(53);
        drop(UnixListener::bind(&sock).unwrap());
        std::fs::write(&lock, "1\n").unwrap();
        assert!(!display_free(&tmp, 53, stale));
        assert!(display_free(&tmp, 53, Duration::ZERO));
        assert!(!sock.exists() && !lock.exists());

        std::fs::remove_dir_all(&tmp).unwrap();
    }

    #[test]
    fn closed_by_default() {
        let a = launch_args("", "/work/p/src", &[], host());
        assert!(has(&a, &["--unshare-all"]));
        assert!(has(&a, &["--clearenv"]));
        assert!(!a.iter().any(|x| x == "--share-net" || x == "--dev-bind"));
        assert!(has(&a, &["--bind", "/boxes/t", "/home/u"]));
        assert!(has(&a, &["--bind", "/work/p", "/work/p"]));
        assert!(has(&a, &["--ro-bind", "/data", "/data"]));
        assert!(has(&a, &["--chdir", "/work/p/src"]));
        assert!(has(
            &a,
            &["--setenv", "PATH", "/run/wrappers/bin:/nix/store/env/bin"]
        ));
        assert!(has(
            &a,
            &[
                "--symlink",
                "/run/donjon/donjon",
                "/run/wrappers/bin/systemd-run"
            ]
        ));
        assert!(a.ends_with(&["--".to_string(), "/nix/store/env/bin/bash".to_string()]));
        assert!(!a.iter().any(|x| x.contains("PROXY") || x == "__bridge"));
    }

    #[test]
    fn falls_back_to_home_when_cwd_is_not_exposed() {
        assert!(has(
            &launch_args("", "/elsewhere", &[], host()),
            &["--chdir", "/home/u"]
        ));
    }

    #[test]
    fn network_goes_through_the_bridge_only() {
        let cmd = ["make".to_string(), "test".to_string()];
        let a = launch_args("[net]\nhost_ports=[8080]\n", "/work/p", &cmd, host());
        assert!(!a.iter().any(|x| x == "--share-net"));
        assert!(has(
            &a,
            &["--setenv", "HTTPS_PROXY", "http://127.0.0.1:3128"]
        ));
        assert!(has(
            &a,
            &[
                "--",
                "/run/donjon/donjon",
                "__bridge",
                "/run/donjon/proxy.sock",
                "3128",
                "8080",
                "--",
                "make",
                "test"
            ]
        ));
    }

    #[test]
    fn log_all_preloads_the_proxy_library_without_opening_anything() {
        let a = launch_args("[net]\nlog_all=true\n", "/work/p", &[], host());
        assert!(has(
            &a,
            &[
                "--setenv",
                "LD_PRELOAD",
                "/nix/store/env/lib/libproxychains4.so"
            ]
        ));
        assert!(has(
            &a,
            &["__bridge", "/run/donjon/proxy.sock", "3128", "--"]
        ));
    }

    #[test]
    fn a_recorder_stands_between_the_programs_and_the_proxy() {
        let h = Host {
            record: Some(("/state/t/record".into(), "1-2.mitm".into())),
            ..host()
        };
        let a = launch_args("[net]\nrecord=true\n", "/work/p", &[], h);
        assert!(has(
            &a,
            &["--bind", "/state/t/record", "/run/donjon/record"]
        ));
        assert!(has(
            &a,
            &["--setenv", "HTTPS_PROXY", "http://127.0.0.1:3129"]
        ));
        let authority = "/run/donjon/record/ca/mitmproxy-ca-cert.pem";
        let pos = |v: &str| {
            a.windows(3)
                .rposition(|w| w == ["--setenv", "SSL_CERT_FILE", v])
        };
        assert!(pos(authority) > pos("/nix/store/env/etc/ssl/certs/ca-bundle.crt"));
        assert!(has(&a, &["--setenv", "NODE_EXTRA_CA_CERTS", authority]));
        assert!(has(
            &a,
            &[
                "__bridge",
                "/run/donjon/proxy.sock",
                "3128",
                "--record",
                "/run/donjon/record/1-2.mitm",
                "/nix/store/env/etc/ssl/certs/ca-bundle.crt",
                "--",
                "/nix/store/env/bin/bash"
            ]
        ));
    }

    #[test]
    fn a_file_trace_wraps_the_command_only() {
        let h = Host {
            trace: Some(("/state/t/trace".into(), "1-2.trace".into())),
            ..host()
        };
        let cmd = ["make".to_string()];
        let a = launch_args("[net]\nhost_ports=[8080]\n", "/work/p", &cmd, h);
        assert!(has(&a, &["--bind", "/state/t/trace", "/run/donjon/trace"]));
        assert!(has(
            &a,
            &[
                "__bridge",
                "/run/donjon/proxy.sock",
                "3128",
                "8080",
                "--",
                "strace"
            ]
        ));
        assert!(a.ends_with(&[
            "|/run/donjon/donjon __trace /run/donjon/trace/1-2.trace".to_string(),
            "--".to_string(),
            "make".to_string()
        ]));
    }

    #[test]
    fn the_recorder_stays_out_of_the_raw_connections() {
        let h = Host {
            record: Some(("/state/t/record".into(), "1-2.mitm".into())),
            ..host()
        };
        let a = launch_args(
            "[net]\nrecord=true\nhosts=[\"198.51.100.7\"]\n",
            "/work/p",
            &[],
            h,
        );
        // What honours the proxy variables goes through the recorder.
        assert!(has(
            &a,
            &["--setenv", "HTTPS_PROXY", "http://127.0.0.1:3129"]
        ));
        assert!(has(
            &a,
            &[
                "--setenv",
                "LD_PRELOAD",
                "/nix/store/env/lib/libproxychains4.so"
            ]
        ));
        // What proxychains carries reaches the policy proxy directly.
        let conf = proxychains_conf();
        assert!(conf.contains("http 127.0.0.1 3128\n"));
        assert!(!conf.contains("3129"));
        assert!(conf.starts_with("strict_chain\nquiet_mode\nproxy_dns\n"));
    }

    #[test]
    fn the_logged_command_is_one_plain_line() {
        assert_eq!(printable(&[]), "shell");
        assert_eq!(
            printable(&["a".to_string(), "b\u{1b}[31m\nc".to_string()]),
            "a b [31m c"
        );
        let long = printable(&["x".repeat(250)]);
        assert_eq!(long.chars().count(), 201);
        assert!(long.ends_with('…'));
        assert_eq!(printable(&["y".repeat(200)]), "y".repeat(200));
    }

    #[test]
    fn declared_env_cannot_shadow_donjon() {
        let a = launch_args(
            "# dev-on\n[env]\nFOO = \"~/x\"\nLANG = \"fr_FR.UTF-8\"\n",
            "/work/p",
            &[],
            host(),
        );
        assert!(has(&a, &["--setenv", "FOO", "/home/u/x"]));
        assert!(has(&a, &["--setenv", "NIX_CFLAGS_COMPILE", "-O2"]));
        assert!(has(
            &a,
            &[
                "--setenv",
                "PATH",
                "/run/wrappers/bin:/nix/store/gcc/bin:/nix/store/env/bin"
            ]
        ));
        let pos = |k: &str, v: &str| a.windows(3).rposition(|w| w == ["--setenv", k, v]);
        assert!(pos("LANG", "C.UTF-8") > pos("LANG", "fr_FR.UTF-8"));
    }

    #[test]
    fn host_devices_and_sockets_are_explicit() {
        let h = Host {
            dev_binds: vec!["/dev/dri".into()],
            ro_binds: vec!["/run/opengl-driver".into()],
            sockets: vec![(
                "/run/user/1000/wayland-1".into(),
                "/run/user/1000/wayland-1".into(),
            )],
            env: vec![("WAYLAND_DISPLAY".into(), "wayland-1".into())],
            ..host()
        };
        let a = launch_args("", "/work/p", &[], h);
        assert!(has(&a, &["--dev-bind", "/dev/dri", "/dev/dri"]));
        assert!(has(
            &a,
            &["--ro-bind", "/run/opengl-driver", "/run/opengl-driver"]
        ));
        assert!(has(
            &a,
            &[
                "--ro-bind",
                "/run/user/1000/wayland-1",
                "/run/user/1000/wayland-1"
            ]
        ));
        assert!(has(&a, &["--setenv", "WAYLAND_DISPLAY", "wayland-1"]));
        assert!(has(&a, &["--setenv", "XDG_RUNTIME_DIR", "/run/user/1000"]));
    }
}
