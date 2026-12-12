//! Egress proxy, host side. The sandbox has no network: its only way out is a
//! Unix socket to this proxy, which only accepts `CONNECT` to a listed domain
//! (port 443) or to a declared host port.

use std::fs::File;
use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const MAX_HEAD: usize = 8192;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, Default)]
pub struct Policy {
    pub domains: Vec<String>,
    pub host_ports: Vec<u16>,
}

#[derive(Debug, PartialEq)]
pub enum Verdict {
    Domain,
    HostPort,
    Refuse(&'static str),
}

pub fn domain_allowed(host: &str, domains: &[String]) -> bool {
    domains.iter().any(|d| {
        host == d
            || host
                .strip_suffix(d.as_str())
                .is_some_and(|h| h.ends_with('.'))
    })
}

pub fn decide(policy: &Policy, host: &str, port: u16) -> Verdict {
    if host == "127.0.0.1" || host == "localhost" {
        return if policy.host_ports.contains(&port) {
            Verdict::HostPort
        } else {
            Verdict::Refuse("undeclared host port")
        };
    }
    if host.parse::<IpAddr>().is_ok() || host.starts_with('[') {
        return Verdict::Refuse("IP address");
    }
    if port != 443 {
        return Verdict::Refuse("port other than 443");
    }
    if domain_allowed(host, &policy.domains) {
        Verdict::Domain
    } else {
        Verdict::Refuse("domain not in the list")
    }
}

/// An allowed domain must not be a way to reach the host itself: loopback,
/// link-local and unspecified addresses are rejected. Private addresses stay
/// allowed (local network services listed on purpose).
pub fn reachable(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => !(a.is_loopback() || a.is_link_local() || a.is_unspecified()),
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => reachable(IpAddr::V4(v4)),
            None => {
                !(a.is_loopback() || a.is_unspecified() || (a.segments()[0] & 0xffc0) == 0xfe80)
            }
        },
    }
}

fn parse_connect(head: &str) -> Option<(String, u16)> {
    let mut parts = head.lines().next()?.split_whitespace();
    if parts.next()? != "CONNECT" {
        return None;
    }
    let (host, port) = parts.next()?.rsplit_once(':')?;
    Some((
        host.trim_end_matches('.').to_ascii_lowercase(),
        port.parse().ok()?,
    ))
}

fn read_head(s: &mut UnixStream) -> Option<String> {
    // Byte by byte: nothing after the header may be consumed.
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        if buf.len() >= MAX_HEAD || s.read(&mut b).ok()? == 0 {
            return None;
        }
        buf.push(b[0]);
    }
    String::from_utf8(buf).ok()
}

fn dial(verdict: &Verdict, host: &str, port: u16) -> Result<TcpStream, String> {
    let addrs: Vec<SocketAddr> = match verdict {
        Verdict::HostPort => vec![SocketAddr::from(([127, 0, 0, 1], port))],
        _ => (host, port)
            .to_socket_addrs()
            .map_err(|e| e.to_string())?
            .filter(|a| reachable(a.ip()))
            .collect(),
    };
    let mut last = "no reachable address".to_string();
    for a in addrs {
        match TcpStream::connect_timeout(&a, CONNECT_TIMEOUT) {
            Ok(s) => return Ok(s),
            Err(e) => last = e.to_string(),
        }
    }
    Err(last)
}

type Log = Arc<Mutex<File>>;

fn log(log: &Log, line: String) {
    if let Ok(mut f) = log.lock() {
        let _ = writeln!(f, "{line}");
    }
}

fn handle(mut client: UnixStream, policy: &Policy, lg: &Log) {
    let Some((host, port)) = read_head(&mut client).as_deref().and_then(parse_connect) else {
        log(lg, "DENIED ? (request that is not a CONNECT)".into());
        let _ = client.write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n");
        return;
    };
    let verdict = decide(policy, &host, port);
    if let Verdict::Refuse(why) = verdict {
        log(lg, format!("DENIED {host}:{port} ({why})"));
        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n");
        return;
    }
    let upstream = match dial(&verdict, &host, port) {
        Ok(s) => s,
        Err(e) => {
            log(lg, format!("FAILED {host}:{port} ({e})"));
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return;
        }
    };
    log(lg, format!("OK {host}:{port}"));
    if client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .is_err()
    {
        return;
    }
    let (Ok(mut c2), Ok(mut u2)) = (client.try_clone(), upstream.try_clone()) else {
        return;
    };
    let (mut c1, mut u1) = (client, upstream);
    let up = std::thread::spawn(move || {
        let _ = std::io::copy(&mut c1, &mut u1);
        let _ = u1.shutdown(Shutdown::Write);
    });
    let _ = std::io::copy(&mut u2, &mut c2);
    let _ = c2.shutdown(Shutdown::Write);
    let _ = up.join();
}

/// Serves the connections of the sandbox until the process exits.
pub fn serve(listener: UnixListener, policy: Policy, log_file: File) {
    let policy = Arc::new(policy);
    let lg: Log = Arc::new(Mutex::new(log_file));
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let (policy, lg) = (policy.clone(), lg.clone());
            std::thread::spawn(move || handle(client, &policy, &lg));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn policy() -> Policy {
        Policy {
            domains: vec!["github.com".into()],
            host_ports: vec![8080],
        }
    }

    #[test]
    fn domains_match_exactly_or_as_subdomain() {
        let d = policy().domains;
        assert!(domain_allowed("github.com", &d));
        assert!(domain_allowed("api.github.com", &d));
        assert!(!domain_allowed("evilgithub.com", &d));
        assert!(!domain_allowed("github.com.evil.net", &d));
    }

    #[test]
    fn decisions() {
        let p = policy();
        assert_eq!(decide(&p, "api.github.com", 443), Verdict::Domain);
        assert_eq!(decide(&p, "127.0.0.1", 8080), Verdict::HostPort);
        assert_eq!(decide(&p, "localhost", 8080), Verdict::HostPort);
        assert!(matches!(decide(&p, "127.0.0.1", 22), Verdict::Refuse(_)));
        assert!(matches!(decide(&p, "github.com", 22), Verdict::Refuse(_)));
        assert!(matches!(decide(&p, "example.com", 443), Verdict::Refuse(_)));
        assert!(matches!(decide(&p, "192.168.1.1", 443), Verdict::Refuse(_)));
        assert!(matches!(decide(&p, "[::1]", 8080), Verdict::Refuse(_)));
        assert!(matches!(decide(&p, "127.0.0.2", 8080), Verdict::Refuse(_)));
    }

    #[test]
    fn host_addresses_are_not_reachable_through_a_domain() {
        assert!(!reachable("127.0.0.1".parse().unwrap()));
        assert!(!reachable("169.254.169.254".parse().unwrap()));
        assert!(!reachable("::1".parse().unwrap()));
        assert!(!reachable("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!reachable("fe80::1".parse().unwrap()));
        assert!(reachable("140.82.121.3".parse().unwrap()));
        assert!(reachable("192.168.1.10".parse().unwrap()));
    }

    #[test]
    fn parses_connect_lines() {
        assert_eq!(
            parse_connect("CONNECT API.GitHub.com.:443 HTTP/1.1\r\n\r\n"),
            Some(("api.github.com".into(), 443))
        );
        assert_eq!(parse_connect("GET http://x/ HTTP/1.1\r\n\r\n"), None);
        assert_eq!(parse_connect("CONNECT nope HTTP/1.1\r\n\r\n"), None);
    }

    fn ask(sock: &std::path::Path, target: &str) -> (String, UnixStream) {
        let mut s = UnixStream::connect(sock).unwrap();
        write!(s, "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").unwrap();
        let head = read_head(&mut s).unwrap();
        (head.lines().next().unwrap().to_string(), s)
    }

    #[test]
    fn end_to_end_through_the_socket() {
        let echo = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = echo.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for mut s in echo.incoming().flatten() {
                let mut b = [0u8; 4];
                s.read_exact(&mut b).unwrap();
                s.write_all(&b).unwrap();
            }
        });
        let dir = std::env::temp_dir().join(format!("donjon-proxy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("p.sock");
        let logp = dir.join("p.log");
        serve(
            UnixListener::bind(&sock).unwrap(),
            Policy {
                domains: vec![],
                host_ports: vec![port],
            },
            File::create(&logp).unwrap(),
        );

        let (status, mut s) = ask(&sock, &format!("127.0.0.1:{port}"));
        assert!(status.contains("200"), "{status}");
        s.write_all(b"ping").unwrap();
        let mut b = [0u8; 4];
        s.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"ping");

        assert!(ask(&sock, "127.0.0.1:1").0.contains("403"));
        assert!(ask(&sock, "example.com:443").0.contains("403"));

        let log = std::fs::read_to_string(&logp).unwrap();
        assert!(log.contains(&format!("OK 127.0.0.1:{port}")));
        assert!(log.contains("DENIED example.com:443"));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
