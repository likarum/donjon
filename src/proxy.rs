//! Egress proxy, host side. The sandbox has no network: its only way out is a
//! Unix socket to this proxy, which only accepts `CONNECT` to a listed domain
//! (port 443) or to a declared host port, and any TCP port of a listed
//! address, by `CONNECT` or plain HTTP.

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
    pub hosts: Vec<IpAddr>,
}

#[derive(Debug, PartialEq)]
pub enum Verdict {
    Domain,
    HostPort,
    Address(IpAddr),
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
    let literal = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = literal.parse::<IpAddr>() {
        return if policy.hosts.contains(&ip) {
            Verdict::Address(ip)
        } else {
            Verdict::Refuse("IP address not in net.hosts")
        };
    }
    if host.starts_with('[') {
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

/// What the sandbox asks for: a tunnel, or a plain HTTP request to forward.
#[derive(Debug, PartialEq)]
struct Request {
    host: String,
    port: u16,
    /// For plain HTTP, the head to send upstream in place of the one received.
    forward: Option<String>,
}

fn authority(text: &str, default_port: Option<u16>) -> Option<(String, u16)> {
    let (host, port) = match text.rsplit_once(':') {
        // A colon inside brackets belongs to an IPv6 address, not to a port.
        Some((h, p)) if !p.contains(']') => (h, p.parse().ok()?),
        _ => (text, default_port?),
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    // The name ends up in the log the user reads in a terminal: nothing but
    // what a host name or an IP literal is made of.
    let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || ".-:[]".contains(c);
    (!host.is_empty() && host.len() <= 253 && host.chars().all(plain)).then_some((host, port))
}

fn parse_request(head: &str) -> Option<Request> {
    let mut lines = head.split("\r\n");
    let mut parts = lines.next()?.split_whitespace();
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if method == "CONNECT" {
        let (host, port) = authority(target, None)?;
        return Some(Request {
            host,
            port,
            forward: None,
        });
    }
    let rest = target.strip_prefix("http://")?;
    let (auth, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if auth.contains('@') {
        return None;
    }
    let (host, port) = authority(auth, Some(80))?;
    // One request per connection: the bytes that follow are relayed as they
    // are, and must not carry a request meant for another host.
    let mut forward = format!("{method} {path} {version}\r\n");
    for line in lines.filter(|l| !l.is_empty()) {
        let name = line.split(':').next().unwrap_or("").to_ascii_lowercase();
        if !matches!(
            name.as_str(),
            "connection" | "proxy-connection" | "proxy-authorization"
        ) {
            forward.push_str(line);
            forward.push_str("\r\n");
        }
    }
    forward.push_str("Connection: close\r\n\r\n");
    Some(Request {
        host,
        port,
        forward: Some(forward),
    })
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
        Verdict::Address(ip) => vec![SocketAddr::new(*ip, port)],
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

/// Log of a session, shared by the proxy threads and the launcher.
pub type Log = Arc<Mutex<File>>;

pub fn open_log(file: File) -> Log {
    Arc::new(Mutex::new(file))
}

/// One line of the session log, stamped with the current time (seconds since
/// the epoch). `donjon log` reads it back.
pub fn note(log: &Log, line: &str) {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    if let Ok(mut f) = log.lock() {
        let _ = writeln!(f, "{now} {line}");
    }
}

fn handle(mut client: UnixStream, policy: &Policy, lg: &Log) {
    let Some(request) = read_head(&mut client).as_deref().and_then(parse_request) else {
        note(lg, "DENIED ? (neither CONNECT nor plain HTTP)");
        let _ = client.write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n");
        return;
    };
    let (host, port) = (request.host, request.port);
    let verdict = match decide(policy, &host, port) {
        // Plain HTTP would send what a listed domain receives in the clear.
        Verdict::Domain | Verdict::HostPort if request.forward.is_some() => {
            Verdict::Refuse("plain HTTP outside net.hosts")
        }
        v => v,
    };
    if let Verdict::Refuse(why) = verdict {
        note(lg, &format!("DENIED {host}:{port} ({why})"));
        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n");
        return;
    }
    let mut upstream = match dial(&verdict, &host, port) {
        Ok(s) => s,
        Err(e) => {
            note(lg, &format!("FAILED {host}:{port} ({e})"));
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return;
        }
    };
    note(lg, &format!("OK {host}:{port}"));
    let started = match &request.forward {
        Some(head) => upstream.write_all(head.as_bytes()),
        None => client.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n"),
    };
    if started.is_err() {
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
pub fn serve(listener: UnixListener, policy: Policy, lg: Log) {
    let policy = Arc::new(policy);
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
            hosts: vec!["10.0.0.7".parse().unwrap()],
        }
    }

    #[test]
    fn listed_addresses_are_reachable_on_any_port() {
        let p = policy();
        let ip = "10.0.0.7".parse().unwrap();
        assert_eq!(decide(&p, "10.0.0.7", 22), Verdict::Address(ip));
        assert_eq!(decide(&p, "10.0.0.7", 8443), Verdict::Address(ip));
        assert!(matches!(decide(&p, "10.0.0.8", 22), Verdict::Refuse(_)));
        assert!(matches!(decide(&p, "10.0.0.70", 22), Verdict::Refuse(_)));
    }

    #[test]
    fn plain_http_is_rewritten_for_the_origin() {
        let r = parse_request(
            "POST http://10.0.0.7:8080/v1/x?a=b HTTP/1.1\r\nHost: 10.0.0.7:8080\r\n\
             Proxy-Connection: keep-alive\r\nContent-Length: 2\r\n\r\n",
        )
        .unwrap();
        assert_eq!((r.host.as_str(), r.port), ("10.0.0.7", 8080));
        assert_eq!(
            r.forward.unwrap(),
            "POST /v1/x?a=b HTTP/1.1\r\nHost: 10.0.0.7:8080\r\nContent-Length: 2\r\n\
             Connection: close\r\n\r\n"
        );
        let r = parse_request("GET http://10.0.0.7 HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(
            (r.port, r.forward.unwrap().starts_with("GET / ")),
            (80, true)
        );
        assert!(parse_request("GET http://u@10.0.0.7/ HTTP/1.1\r\n\r\n").is_none());
        assert!(parse_request("GET /local HTTP/1.1\r\n\r\n").is_none());
        let c = parse_request("CONNECT Example.com.:443 HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(
            (c.host.as_str(), c.port, c.forward),
            ("example.com", 443, None)
        );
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
    fn only_plain_host_names_are_accepted() {
        for bad in [
            "\u{1b}]0;x\u{7}h:443",
            "a\u{9b}31m.x:443",
            "h\u{0}.x:443",
            ":443",
        ] {
            assert!(parse_request(&format!("CONNECT {bad} HTTP/1.1\r\n\r\n")).is_none());
        }
        assert!(parse_request("CONNECT [::1]:443 HTTP/1.1\r\n\r\n").is_some());
    }

    #[test]
    fn a_connect_target_needs_a_port() {
        assert!(parse_request("CONNECT nope HTTP/1.1\r\n\r\n").is_none());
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
                hosts: vec![],
            },
            open_log(File::create(&logp).unwrap()),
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
        assert!(log.contains(&format!(" OK 127.0.0.1:{port}\n")));
        assert!(log.contains(" DENIED example.com:443 ("));
        // Every line starts with its time.
        assert!(log
            .lines()
            .all(|l| l.split(' ').next().unwrap().parse::<u64>().is_ok()));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
