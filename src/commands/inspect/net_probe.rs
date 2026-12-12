//! TCP connects, nothing else: no data is sent to the other side.
use serde::Serialize;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PortState {
    Open,
    /// The host answered that nothing listens.
    Refused,
    /// No answer in time: switched off, filtered, or not there.
    NoAnswer,
    /// The network said the address cannot be reached.
    Unreachable,
}

pub fn connect(ip: IpAddr, port: u16, timeout: Duration) -> PortState {
    match TcpStream::connect_timeout(&SocketAddr::new(ip, port), timeout) {
        Ok(_) => PortState::Open,
        Err(e) => match e.kind() {
            std::io::ErrorKind::ConnectionRefused => PortState::Refused,
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => PortState::NoAnswer,
            _ => PortState::Unreachable,
        },
    }
}

/// Runs `job` for every item with at most `threads` threads; results come back in input order.
pub fn parallel<T: Sync, R: Send>(
    items: &[T],
    threads: usize,
    job: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    let next = AtomicUsize::new(0);
    let out: Mutex<Vec<(usize, R)>> = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..threads.clamp(1, items.len().max(1)) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::SeqCst);
                    let Some(item) = items.get(i) else { break };
                    let r = job(item);
                    if let Ok(mut o) = out.lock() {
                        o.push((i, r));
                    }
                }
            });
        }
    });
    let mut v = out.into_inner().unwrap_or_default();
    v.sort_by_key(|(i, _)| *i);
    v.into_iter().map(|(_, r)| r).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, TcpListener};

    #[test]
    fn open_and_refused_on_localhost() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let t = Duration::from_secs(5);
        assert_eq!(connect(ip, port, t), PortState::Open);
        drop(l);
        // Windows retries a refused connection for about two seconds before it says so.
        assert_eq!(connect(ip, port, t), PortState::Refused);
    }

    #[test]
    fn parallel_keeps_the_order() {
        let items: Vec<u32> = (0..50).collect();
        assert_eq!(
            parallel(&items, 8, |i| i * 2),
            (0..50).map(|i| i * 2).collect::<Vec<_>>()
        );
        assert!(parallel(&Vec::<u32>::new(), 8, |i| *i).is_empty());
    }
}
