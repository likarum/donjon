# donjon

Run a shell or a command inside a [bubblewrap](https://github.com/containers/bubblewrap)
sandbox described by a single TOML file: the Nix packages available, the
directories visible and the domains reachable. Anything not declared is denied.

Linux only for now.

> [!WARNING]
> donjon is a personal project. It has not been independently audited and
> comes with no warranty. It reduces what a program can reach; it is not a
> guarantee of containment. Read [Limits](#limits) before you rely on it, and
> do not use it as your only protection against code you believe is hostile.

## Example

`~/.config/donjon/llm.toml`:

```toml
[run]
nixpkgs = "nixos-26.11"
packages = ["crush", "git", "ripgrep"]

[fs]
home = "~/donjons/llm"
rw = ["."]

[net]
domains = ["github.com", "githubusercontent.com"]
host_ports = [8080]
```

```console
$ cd my-project
$ donjon llm
[donjon llm] ~/my-project $
```

In this shell, the current project is the only host directory visible, the
network is limited to GitHub over HTTPS and to port 8080 of the host, and `~`
is a directory that belongs to the sandbox.

[`examples/llm.toml`](examples/llm.toml) is a fuller version with Rust, Python,
shell and network tools.

## Install

You need Nix with flakes enabled.

```console
$ nix profile install github:likarum/donjon
```

On NixOS, add the repository to the `inputs` of your system flake, then:

```nix
environment.systemPackages = [ inputs.donjon.packages.${pkgs.system}.default ];
```

## Commands

| Command | Effect |
|---|---|
| `donjon NAME` | Run `run.command` in the sandbox `NAME`, or open a shell if there is none. |
| `donjon NAME --shell` | Open a shell in the sandbox `NAME`. |
| `donjon NAME -- CMD…` | Run `CMD` in the sandbox `NAME`. |
| `donjon launcher NAME` | Write the menu entry declared in `[launcher]`, or remove it if the section is gone. |
| `donjon show NAME` | Show what the sandbox can read, write and reach. |
| `donjon log NAME` | List the connections allowed and denied, for each of the last ten sessions. |
| `donjon log NAME --detail` | List every connection of those sessions, in order, with its time. |
| `donjon log NAME --files` | List the hidden paths the programs asked for and the accesses refused (needs `fs.trace`). |
| `donjon update NAME` | Move nixpkgs to the latest revision of the branch. |
| `donjon update --all` | Do the same for every sandbox. |

No command-line option changes what a sandbox allows: the TOML file is the
only source.

## The TOML file

A sandbox `NAME` is described by `~/.config/donjon/NAME.toml`. An unknown key
is an error.

| Key | Role |
|---|---|
| `run.nixpkgs` | Branch or revision of `NixOS/nixpkgs`. Required. |
| `run.packages` | Packages of the sandbox: nixpkgs attributes or expressions, such as `python3.withPackages (p: [ p.requests ])`. |
| `run.dev` | `true` for a build environment like `nix-shell -p`: C compiler, `pkg-config` and the headers of the packages. |
| `run.command` | What `donjon NAME` runs, as a list of arguments. An argument starting with `~/` is relative to the home. Without it, `donjon NAME` opens a shell. |
| `fs.home` | Host directory used as `~` in the sandbox. Required, created if missing. |
| `fs.rw` | Host paths visible read-write. |
| `fs.ro` | Host paths visible read-only. |
| `fs.cow` | Host directories writable on the surface: writes stay in memory and vanish on exit. |
| `fs.protect_git` | `true` by default: in a `fs.rw` path that holds a Git repository, `.git/config` and `.git/hooks` stay read-only. |
| `fs.trace` | `true` to run the command under strace and keep the file accesses that failed. Opens nothing; see [Watching a program](#watching-a-program). |
| `net.domains` | Domains reachable over HTTPS (port 443), subdomains included. |
| `net.host_ports` | TCP ports of the host reachable at `127.0.0.1` from the sandbox. |
| `net.hosts` | IP addresses reachable on any TCP port. For a machine you trust on your network. |
| `net.log_all` | `true` to log every TCP connection attempt, including those of programs that ignore the proxy variables. Opens nothing. |
| `net.record` | `true` to record the content of the HTTPS exchanges. Opens nothing; see [Watching a program](#watching-a-program). |
| `desktop.gpu` | Lend the graphics card (`/dev/dri`, drivers). |
| `desktop.wayland` | Lend the Wayland display of the host through a restricted socket (`wp_security_context_v1`): windows and input only, no screen capture, virtual keyboard or clipboard manager. Refused if the compositor lacks the protocol. |
| `desktop.x11` | Start an X server reserved for the sandbox, displayed through Wayland. The X server of the host stays invisible. |
| `desktop.audio` | Lend sound (PipeWire, PulseAudio). |
| `desktop.gamepads` | Lend the gamepads plugged in at launch, not keyboards or mice. |
| `desktop.awake` | Prevent the host from sleeping while the sandbox runs. |
| `env` | Environment variables of the sandbox. A value starting with `~/` is relative to the home. |
| `launcher.name` | Name of the sandbox in the application menu. Needs `run.command`. |
| `launcher.icon` | Icon of the menu entry: a name of the icon theme, or a path on the host. |

In `fs`, `~` is the home of the host and a relative path starts from the
directory where `donjon` is launched. Each path appears in the sandbox at the
same place as on the host.

`bashInteractive`, `coreutils` and `cacert` are always present.

Every `desktop` key defaults to `false`. A game usually needs `gpu`, `wayland`
or `x11`, `audio` and `gamepads`:

```toml
[run]
nixpkgs = "nixos-26.11"
packages = ["steam-run"]
command = ["steam-run", "~/MyGame/start"]

[fs]
home = "~/donjons/game"

[desktop]
gpu = true
x11 = true
audio = true
gamepads = true
awake = true
```

[launcher]
name = "My Game"
icon = "~/donjons/game/MyGame/icon.png"
```

```console
$ donjon game            # starts the game
$ donjon launcher game   # adds it to the application menu
```

`donjon launcher` writes `~/.local/share/applications/donjon-NAME.desktop`,
which runs `donjon NAME`. Started from a menu, donjon has no terminal: build
progress and errors are shown as desktop notifications (`notify-send`).

## Watching a program

`donjon log NAME` shows where a sandbox tried to connect. Each session has its
start time, its duration, its command and how it ended; each target has the
time of its first and last attempt:

```console
$ donjon log game
── Session 1 of 2 ── 2026-12-17 10:36:44 ── 55 s ── exit 0
  command    steam-run /home/me/MyGame/start
  Denied
    10:36:46                1  telemetry.example.net:443 (domain not in the list)
  Allowed
    10:36:45 → 10:37:31    14  api.example.com:443

── Session 2 of 2 ── 2026-12-17 10:42:12 ── 3 min 10 s ── running
  command    steam-run /home/me/MyGame/start
  No connection.
```

Two keys of `[net]` show more. Neither opens anything: what is not in
`net.domains`, `net.host_ports` or `net.hosts` stays denied.

- `log_all = true` sends the plain TCP connections of the programs to the
  proxy too, with [proxychains-ng](https://github.com/rofl0r/proxychains-ng).
  Without it, a program that ignores `HTTPS_PROXY` fails without a trace; with
  it, the attempt is in the log with the name it asked for. It does not apply
  to statically linked programs.
- `record = true` starts [mitmproxy](https://mitmproxy.org) in the sandbox,
  between the programs and the proxy. The decrypted requests and answers of
  each session go to a file that `donjon log` names. A request to a denied
  domain is recorded as well, then denied.

To read the recording of a session, use the tools of mitmproxy from the
sandbox, where the recordings are in `/run/donjon/record`:

```console
$ donjon game -- mitmdump -n -r /run/donjon/record/SESSION.mitm --flow-detail 2
$ donjon game -- mitmproxy -n -r /run/donjon/record/SESSION.mitm
```

`record` is for the time of an analysis, not for everyday use:

- The recordings hold passwords, tokens and cookies in the clear. They stay
  in `~/.local/state/donjon/NAME/record`, readable by you only, and leave with
  the log of their session (the last ten are kept).
- The programs are told to trust the certificate authority of the recorder
  (`SSL_CERT_FILE`, `CURL_CA_BUNDLE`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`,
  `NODE_EXTRA_CA_CERTS`). A program with its own list of authorities or a
  pinned certificate refuses the connection; the authority to add by hand is
  `/run/donjon/record/ca/mitmproxy-ca-cert.pem`.
- The recorder runs in the sandbox: a program that wants to hide from it can
  talk to the proxy directly, or read the earlier recordings. The proxy
  outside the sandbox stays the one that decides what goes out.
- Only what goes through the proxy variables is recorded. The connections
  redirected by `log_all` and the plain TCP connections to the `net.hosts`
  addresses reach the proxy directly: they are in the log, without their
  content.
- The recorder answers a connection before the proxy is asked: a program sees
  a denied domain as a server that answers with an error, and a connection on
  which the program sends nothing is not in the log.

### Files

In the sandbox, a path that was not declared does not exist: a program that
looks for it gets "no such file", and nothing tells you it looked. With
`trace = true` in `[fs]`, the command runs under
[strace](https://strace.io) and `donjon log NAME --files` shows, for each
session:

```console
$ donjon log game --files
── Session 1 of 1 ── 2026-12-17 13:53:14 ── 58 s ── exit 0
  command    steam-run /home/me/MyGame/start
  Asked for, hidden from the sandbox (present on the host)
    13:53:14      7  /etc/machine-id  (game.bin, libuv-worker)
    13:53:16      1  /home/me/.ssh  (game.bin)
  Refused
    13:53:20      1  /data/saves/slot1  EROFS openat  (game.bin)
```

- The first list is what the sandbox hid: paths the programs asked for, that
  exist on your machine and not in the sandbox. A path missing on both sides
  is not shown: programs probe thousands of them.
- The second list is what the sandbox refused: a write on a `fs.ro` path, a
  file of another user.
- Each line has the time of the first attempt, the number of attempts and the
  programs that made them.

`trace` is for the time of an analysis too:

- strace slows the programs down, and a program that refuses to be traced, or
  that traces its own children, does not work under it.
- The trace is written from inside the sandbox: a program that wants to hide
  from it can alter it. `donjon log --files` treats it as untrusted text.
- The trace is capped: past a large number of distinct paths the listing ends
  with the number of calls it did not keep, and a trace file is read only up to
  a few MiB.
- To tell whether a path is hidden, `donjon log --files` looks each one up on
  the host, without following links. Nothing is looked up while the sandbox
  runs.
- Being asked for is not being read: a hidden path stayed hidden. A program
  often looks for a well-known path without wanting its content.

## Package versions

On the first launch, donjon resolves the nixpkgs branch, builds the packages
and writes `NAME.lock` next to the TOML: the revision, its hash and the path
of the environment. Later launches start without evaluating anything.

- You change `run.packages`: the environment is rebuilt on the next launch, on
  the same revision.
- You want newer versions: `donjon update NAME`.
- You want to go back: restore the previous `NAME.lock`.

Commit the `.lock` with the `.toml`: it is what gives the same sandbox on
another machine.

## What the sandbox cannot see

- **Your files**: only `/nix/store`, the home of the sandbox and the declared
  paths exist. Your real home, `/etc` and other disks are absent.
- **Your environment**: host variables are not passed on (tokens,
  `SSH_AUTH_SOCK`, D-Bus session).
- **The network**: the sandbox has no network interface. Its only way out is a
  proxy run by donjon, outside the sandbox, which applies `net.domains` and
  `net.host_ports`. Nothing listening inside the sandbox is reachable from the
  host or the local network.

donjon refuses to start if a writable path covers your home or donjon's own
configuration.

## Limits

- Domain filtering relies on the `HTTPS_PROXY` and `HTTP_PROXY` variables. A
  program that ignores them has no network at all.
- For `net.domains`, only HTTPS on port 443 goes out: no plain HTTP, no SSH.
  No UDP at all.
- `net.hosts` also goes through the proxy. donjon preloads
  [proxychains-ng](https://github.com/rofl0r/proxychains-ng) so that plain
  TCP connections (ssh, a raw socket) reach it too; this does not apply to
  statically linked programs, which need to speak to the HTTP proxy
  themselves.
- An allowed domain that resolves to a private address stays reachable, so
  that services of the local network work. Addresses of the host itself
  (loopback, link-local) are always refused.
- A writable project is trusted by the host afterwards: whatever the sandbox
  writes there (`.envrc`, `flake.nix`, `Makefile`, source code) runs when you
  run it. `fs.protect_git` only blocks the two simplest ways to make `git`
  itself run a command on the host; it does not cover a `.git/commondir` file
  or a crafted submodule. Mount `.git` with `fs.ro` if the sandbox does not
  need to commit.
- `/nix/store` is readable in full.
- What `desktop` lends is a real opening. With `wayland = true` the sandbox
  talks to the compositor of the host; which protocols remain on the
  restricted socket is the compositor's decision. With `audio = true` it can
  also record the microphone. With `gpu = true` it talks to the kernel
  graphics driver.
- The sandbox has neither systemd nor a D-Bus bus. `systemd-run` is replaced
  by a command that runs in place, without a unit or resource limits.
- `desktop.x11` and `desktop.awake` need a Wayland session and
  `systemd-inhibit` on the host.
- donjon does not protect against a flaw in the kernel or in bubblewrap.

## Develop

```console
$ nix develop
$ cargo test
$ cargo build && tests/e2e.sh
```

`tests/e2e.sh` starts a real sandbox and checks what it can read, write
and reach; it needs Nix and Internet access.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT), at your option.
