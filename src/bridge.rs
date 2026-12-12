//! Bridge, sandbox side. Listens on the loopback of the sandbox and relays each
//! connection to the Unix socket of the host proxy, then runs the command.

use crate::config::{Result, PROXY_PORT};
use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::process::Command;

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

/// `SOCK PORT... -- CMD...`
pub fn run(args: &[String]) -> Result<i32> {
    let usage = "internal usage: __bridge SOCK PORT... -- CMD...";
    let split = args.iter().position(|a| a == "--").ok_or(usage)?;
    let (sock, ports) = args[..split].split_first().ok_or(usage)?;
    let cmd = &args[split + 1..];
    let program = cmd.first().ok_or(usage)?;
    for p in ports {
        let port: u16 = p.parse().map_err(|_| format!("invalid port: {p}"))?;
        listen("127.0.0.1", sock, port).map_err(|e| format!("listening on port {port}: {e}"))?;
        // `localhost` may resolve to ::1; a missing IPv6 is not an error.
        let _ = listen("::1", sock, port);
    }
    let status = Command::new(program)
        .args(&cmd[1..])
        .status()
        .map_err(|e| format!("{program}: {e}"))?;
    Ok(status.code().unwrap_or(1))
}
