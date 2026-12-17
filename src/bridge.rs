//! Bridge, sandbox side. Listens on the loopback of the sandbox and relays each
//! connection to the Unix socket of the host proxy, then runs the command.
//! With `net.record`, it also starts the recorder the programs go through.

use crate::config::{Result, PROXY_PORT, RECORD_PORT};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};

/// Certificate of the recorder's authority, relative to the directory of the
/// recordings.
pub const AUTHORITY: &str = "ca/mitmproxy-ca-cert.pem";

fn tunnel(mut client: TcpStream, sock: &str, port: u16) {
    let Ok(mut up) = UnixStream::connect(sock) else {
        return;
    };
    // The proxy port is relayed as is: the client already speaks CONNECT on it.
    // For a host port, the bridge is the one that asks for the tunnel.
    if port != PROXY_PORT {
        if write!(up, "CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n").is_err() {
            return;
        }
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match up.read(&mut b) {
                Ok(1) if head.len() < 4096 => head.push(b[0]),
                _ => return,
            }
        }
        if !head.starts_with(b"HTTP/1.1 200") {
            return;
        }
    }
    let (Ok(mut c2), Ok(mut u2)) = (client.try_clone(), up.try_clone()) else {
        return;
    };
    let t = std::thread::spawn(move || {
        let _ = std::io::copy(&mut client, &mut up);
        let _ = up.shutdown(Shutdown::Write);
    });
    let _ = std::io::copy(&mut u2, &mut c2);
    let _ = c2.shutdown(Shutdown::Write);
    let _ = t.join();
}

fn listen(addr: &str, sock: &str, port: u16) -> std::io::Result<()> {
    let listener = TcpListener::bind((addr, port))?;
    let sock = sock.to_string();
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let sock = sock.clone();
            std::thread::spawn(move || tunnel(client, &sock, port));
        }
    });
    Ok(())
}

/// mitmdump in front of the proxy: it decrypts what the programs send, writes
/// it to `flows` and passes it on. A request is read before the proxy is asked
/// for the connection, so one to a refused domain is recorded too.
fn start_recorder(flows: &str, bundle: &str) -> Result<Child> {
    let dir = Path::new(flows)
        .parent()
        .ok_or("recording without a directory")?;
    let authority = dir.join(AUTHORITY);
    let confdir = authority.parent().unwrap_or(dir);
    let mut child = Command::new("mitmdump")
        .args(["--quiet", "--listen-host", "127.0.0.1"])
        .args(["--listen-port", &RECORD_PORT.to_string()])
        .args(["--mode", &format!("upstream:http://127.0.0.1:{PROXY_PORT}")])
        .args(["--set", &format!("confdir={}", confdir.display())])
        .args(["--set", "connection_strategy=lazy"])
        // Downloads are passed on without being kept.
        .args(["--set", "stream_large_bodies=1m"])
        .args(["--set", &format!("ssl_verify_upstream_trusted_ca={bundle}")])
        .args(["-w", flows])
        // Its own connections go straight to the proxy.
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::null())
        .spawn()
        .map_err(|e| format!("mitmdump: {e}"))?;
    for _ in 0..300 {
        // The probe is a connection the recorder would record, so it is tried
        // only once the certificate is written, and only one of them succeeds.
        if authority.exists() {
            if let Ok(probe) = TcpStream::connect(("127.0.0.1", RECORD_PORT)) {
                let _ = probe.shutdown(Shutdown::Both);
                return Ok(child);
            }
        }
        if let Ok(Some(status)) = child.try_wait() {
            return Err(format!("the recorder (mitmdump) stopped at once: {status}"));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = child.kill();
    Err("the recorder (mitmdump) did not start".into())
}

/// SIGTERM, not SIGKILL: the recorder has to flush its file. The wait is bounded
/// to five seconds, so a recorder that does not go away cannot hold the command
/// that has already finished.
fn stop_recorder(mut child: Child) {
    // An external `kill`: the crate has no libc dependency, and coreutils is
    // always in the sandbox env (see `BASE` in `src/lock.rs`).
    let asked = Command::new("kill")
        .arg(child.id().to_string())
        .status()
        .is_ok_and(|s| s.success());
    if !asked {
        let _ = child.kill();
        let _ = child.wait();
        return;
    }
    for _ in 0..50 {
        match child.try_wait() {
            Ok(Some(_)) => return,
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(100)),
            Err(_) => break,
        }
    }
    // It did not flush in time; it is left no choice.
    let _ = child.kill();
    let _ = child.wait();
}

/// `SOCK PORT... [--record FLOWS CA_BUNDLE] -- CMD...`
pub fn run(args: &[String]) -> Result<i32> {
    let usage = "internal usage: __bridge SOCK PORT... [--record FLOWS CA_BUNDLE] -- CMD...";
    let split = args.iter().position(|a| a == "--").ok_or(usage)?;
    let (sock, rest) = args[..split].split_first().ok_or(usage)?;
    let (ports, record) = match rest.iter().position(|a| a == "--record") {
        Some(i) => (&rest[..i], Some(&rest[i + 1..])),
        None => (rest, None),
    };
    let cmd = &args[split + 1..];
    let program = cmd.first().ok_or(usage)?;
    for p in ports {
        let port: u16 = p.parse().map_err(|_| format!("invalid port: {p}"))?;
        listen("127.0.0.1", sock, port).map_err(|e| format!("listening on port {port}: {e}"))?;
        // `localhost` may resolve to ::1; a missing IPv6 is not an error.
        let _ = listen("::1", sock, port);
    }
    let recorder = match record {
        Some([flows, bundle]) => Some(start_recorder(flows, bundle)?),
        Some(_) => return Err(usage.into()),
        None => None,
    };
    let status = Command::new(program).args(&cmd[1..]).status();
    if let Some(child) = recorder {
        stop_recorder(child);
    }
    let status = status.map_err(|e| format!("{program}: {e}"))?;
    Ok(status.code().unwrap_or(1))
}
