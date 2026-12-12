mod bridge;
mod config;
mod lock;
mod proxy;
mod sandbox;
mod shim;
mod wayland;

use config::Result;
use std::collections::BTreeMap;

const USAGE: &str = "\
donjon — bwrap sandboxes described by a TOML file

  donjon NAME            run run.command in the sandbox NAME, or a shell
  donjon NAME --shell    open a shell in the sandbox NAME
  donjon NAME -- CMD...  run CMD in the sandbox NAME
  donjon launcher NAME   write the menu entry declared in [launcher]
  donjon show NAME       what the sandbox can read, write and reach
  donjon log NAME        connections allowed and denied in the last sessions
  donjon update NAME     move nixpkgs to the latest revision of the branch
  donjon update --all    the same for every sandbox

One sandbox = one file ~/.config/donjon/NAME.toml. Anything not declared
there is denied.";

/// Progress and errors go to the terminal, and to a desktop notification
/// when there is none: a sandbox started from a menu has nowhere to print.
fn say(message: &str) {
    use std::io::IsTerminal;
    eprintln!("donjon: {message}");
    if !std::io::stderr().is_terminal() {
        let _ = std::process::Command::new("notify-send")
            .args(["--app-name=donjon", "--", "donjon", message])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
}

fn main() {
    let mut argv = std::env::args();
    let invoked_as = argv.next().unwrap_or_default();
    let args: Vec<String> = argv.collect();
    if std::path::Path::new(&invoked_as)
        .file_name()
        .is_some_and(|n| n == shim::NAME)
    {
        std::process::exit(shim::run(&args));
    }
    let code = match dispatch(&args) {
        Ok(code) => code,
        Err(e) => {
            say(&e);
            1
        }
    };
    std::process::exit(code);
}

fn dispatch(args: &[String]) -> Result<i32> {
    let strs: Vec<&str> = args.iter().map(String::as_str).collect();
    match strs.as_slice() {
        [] | ["help"] | ["-h"] | ["--help"] => usage(),
        ["__bridge", ..] => bridge::run(&args[1..]),
        ["show", name] => show(name),
        ["log", name] => log(name),
        ["update", "--all"] => {
            for name in config::list()? {
                update(&name)?;
            }
            Ok(0)
        }
        ["update", name] => update(name),
        ["launcher", name] => launcher(name),
        [name] if !name.starts_with('-') => enter(name, None),
        [name, "--shell"] if !name.starts_with('-') => enter(name, Some(&[])),
        [name, "--", ..] if !name.starts_with('-') && args.len() > 2 => {
            enter(name, Some(&args[2..]))
        }
        _ => {
            eprintln!("{USAGE}");
            Ok(2)
        }
    }
}

fn usage() -> Result<i32> {
    println!("{USAGE}");
    let names = config::list()?;
    if !names.is_empty() {
        println!("\nSandboxes: {}", names.join(", "));
    }
    Ok(0)
}

fn update(name: &str) -> Result<i32> {
    let p = config::paths(name)?;
    let cfg = config::load(&p)?;
    lock::ensure(name, &cfg, &p, true)?;
    Ok(0)
}

/// `run.command` with `~/` resolved: no shell does it in the sandbox.
fn declared_command(cfg: &config::Config, home: &std::path::Path) -> Vec<String> {
    cfg.run
        .command
        .iter()
        .map(|arg| match arg.strip_prefix("~/") {
            Some(rest) => home.join(rest).to_string_lossy().into_owned(),
            None => arg.clone(),
        })
        .collect()
}

fn launcher(name: &str) -> Result<i32> {
    let p = config::paths(name)?;
    let cfg = config::load(&p)?;
    let file = config::desktop_file(name)?;
    let Some(l) = &cfg.launcher else {
        return match std::fs::remove_file(&file) {
            Ok(()) => {
                println!("removed {}", file.display());
                Ok(0)
            }
            Err(_) => Err(format!("{}: no [launcher] section", p.toml.display())),
        };
    };
    let home = config::home_dir()?;
    let escape = |s: &str| s.replace('\\', "\\\\");
    let mut entry = format!(
        "[Desktop Entry]\nType=Application\nName={}\nComment=donjon sandbox {name}\n\
         Exec=donjon {name}\nTerminal=false\n",
        escape(&l.name)
    );
    if let Some(icon) = &l.icon {
        let icon = match icon.strip_prefix("~/") {
            Some(rest) => home.join(rest).to_string_lossy().into_owned(),
            None => icon.clone(),
        };
        entry.push_str(&format!("Icon={}\n", escape(&icon)));
    }
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::write(&file, entry).map_err(|e| format!("{}: {e}", file.display()))?;
    println!("wrote {}", file.display());
    Ok(0)
}

fn enter(name: &str, command: Option<&[String]>) -> Result<i32> {
    let p = config::paths(name)?;
    let cfg = config::load(&p)?;
    let host_home = config::home_dir()?;
    let declared = declared_command(&cfg, &host_home);
    let command = command.unwrap_or(&declared);
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    // Mounts are checked before any build: a refused config must not cost a
    // download.
    let mounts = config::mounts(&cfg, &p, &host_home, &cwd)?;
    let lock = lock::ensure(name, &cfg, &p, false)?;
    let dev_env = lock::dev_env(&cfg, &p, &lock)?;
    sandbox::run(
        &sandbox::Launch {
            name,
            cfg: &cfg,
            lock: &lock,
            mounts: &mounts,
            host_home: &host_home,
            cwd: &cwd,
            command,
            dev_env: &dev_env,
        },
        &p,
    )
}

fn show(name: &str) -> Result<i32> {
    let p = config::paths(name)?;
    let cfg = config::load(&p)?;
    let or_none = |v: &[String]| {
        if v.is_empty() {
            "nothing".to_string()
        } else {
            v.join(", ")
        }
    };
    let pin = match lock::load(&p) {
        Some(l)
            if l.nixpkgs == cfg.run.nixpkgs
                && l.packages == lock::wanted(&cfg)
                && l.dev == cfg.run.dev =>
        {
            format!("pinned to {}", lock::short(&l.rev))
        }
        Some(_) => "config changed, rebuilt on the next launch".into(),
        None => "not built yet".into(),
    };
    let ports: Vec<String> = cfg.net.host_ports.iter().map(u16::to_string).collect();
    println!("Sandbox {name}  ({})", p.toml.display());
    println!("  packages           {}", or_none(&cfg.run.packages));
    if !cfg.run.command.is_empty() {
        println!("  command            {}", cfg.run.command.join(" "));
    }
    if let Some(l) = &cfg.launcher {
        let state = match config::desktop_file(name) {
            Ok(f) if f.exists() => "in the menu",
            _ => "not written, run donjon launcher",
        };
        println!("  menu entry         {} ({state})", l.name);
    }
    println!("  nixpkgs            {} ({pin})", cfg.run.nixpkgs);
    println!("  sandbox home       {}", cfg.fs.home);
    println!("  read-write         {}", or_none(&cfg.fs.rw));
    if cfg.fs.protect_git && !cfg.fs.rw.is_empty() {
        println!("                     (.git/config and .git/hooks read-only)");
    }
    println!("  read-only          {}", or_none(&cfg.fs.ro));
    println!("  disposable writes  {}", or_none(&cfg.fs.cow));
    println!(
        "  domains (HTTPS)    {}",
        if cfg.net.domains.is_empty() {
            "none".into()
        } else {
            format!("{} and their subdomains", cfg.net.domains.join(", "))
        }
    );
    println!(
        "  host ports         {}",
        if ports.is_empty() {
            "none".into()
        } else {
            ports.join(", ")
        }
    );
    if !cfg.net.hosts.is_empty() {
        let hosts: Vec<String> = cfg.net.hosts.iter().map(|ip| ip.to_string()).collect();
        println!("  addresses          {} (any TCP port)", hosts.join(", "));
    }
    let d = &cfg.desktop;
    let lent: Vec<&str> = [
        (d.gpu, "graphics card"),
        (d.wayland, "Wayland display"),
        (d.x11, "dedicated X server"),
        (d.audio, "sound"),
        (d.gamepads, "gamepads"),
    ]
    .iter()
    .filter_map(|(on, what)| on.then_some(*what))
    .collect();
    println!(
        "  lent by the host   {}",
        if lent.is_empty() {
            "nothing".into()
        } else {
            lent.join(", ")
        }
    );
    if cfg.run.dev {
        println!("  build              C compiler and headers of the packages (like nix-shell)");
    }
    if d.awake {
        println!("  sleep              blocked while the sandbox runs");
    }
    if !cfg.env.is_empty() {
        let names: Vec<&str> = cfg.env.keys().map(String::as_str).collect();
        println!("  variables          {}", names.join(", "));
    }
    println!("Everything else is invisible: your real home, /etc, other disks, the network.");
    Ok(0)
}

fn ago(seconds: u64) -> String {
    match seconds {
        s if s < 120 => format!("{s} s"),
        s if s < 7200 => format!("{} min", s / 60),
        s if s < 172_800 => format!("{} h", s / 3600),
        s => format!("{} days", s / 86_400),
    }
}

fn log(name: &str) -> Result<i32> {
    let p = config::paths(name)?;
    let files = config::logs(&p.state);
    if files.is_empty() {
        return Err(format!(
            "no log for {name} ({})",
            p.state.join("log").display()
        ));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    for path in files {
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let started = stem.split('-').next().and_then(|s| s.parse::<u64>().ok());
        match started {
            Some(t) => println!("Session started {} ago", ago(now.saturating_sub(t))),
            None => println!("Session {stem}"),
        }
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        let mut groups: BTreeMap<&str, BTreeMap<&str, usize>> = BTreeMap::new();
        for line in text.lines() {
            if let Some((kind, rest)) = line.split_once(' ') {
                *groups.entry(kind).or_default().entry(rest).or_default() += 1;
            }
        }
        for (kind, title) in [
            ("DENIED", "Denied"),
            ("FAILED", "Failed"),
            ("OK", "Allowed"),
        ] {
            if let Some(entries) = groups.get(kind) {
                println!("  {title}:");
                for (target, n) in entries {
                    println!("    {n:>4}  {target}");
                }
            }
        }
        if groups.is_empty() {
            println!("  No connection.");
        }
    }
    Ok(0)
}
