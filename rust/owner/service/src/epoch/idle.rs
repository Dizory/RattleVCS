// SPDX-License-Identifier: MIT
//! Wait for work without repeatedly walking every repository while idle.
//! A wakeup is only a hint. It never accepts a connection or reads control.
use super::{bad, Epoch};
use std::{
    ffi::c_int,
    io,
    net::TcpListener,
    os::{fd::{AsRawFd, RawFd}, unix::net::UnixStream},
    time::{Duration, Instant},
};

// Bound background detection of worker exits and storage changes. Every
// request still goes through a fresh check, even on an already busy socket.
const RECHECK: Duration = Duration::from_millis(500);
const POLLIN: i16 = 1;
const POLLNVAL: i16 = 0x20;

#[repr(C)]
struct PollFd {
    fd: c_int,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
    fn poll(fds: *mut PollFd, count: usize, timeout_ms: c_int) -> c_int;
}

fn wait_ms(remaining: Duration) -> c_int {
    remaining.min(RECHECK).as_millis() as c_int
}

fn wait(listener: &TcpListener, control: &UnixStream, local: Option<RawFd>, ms: c_int) -> io::Result<bool> {
    let mut fds = [listener.as_raw_fd(), control.as_raw_fd(), local.unwrap_or(-1)].map(|fd| PollFd {
        fd,
        events: POLLIN,
        revents: 0,
    });
    // SAFETY: Linux pollfd layout and writable entries for the live descriptors.
    // A negative descriptor disables the optional slot. None are transferred.
    let n = unsafe { poll(fds.as_mut_ptr(), fds.len(), ms) };
    if n < 0 {
        let err = io::Error::last_os_error();
        return match err.kind() {
            io::ErrorKind::Interrupted => Ok(false),
            _ => Err(err),
        };
    }
    if fds.iter().any(|f| f.revents & POLLNVAL != 0) {
        return Err(bad());
    }
    // Hangup is significant. The stop parser must distinguish a complete
    // frame followed by EOF from an unexpected disconnect.
    Ok(n != 0)
}

impl Epoch {
    pub fn wait_idle(&self, listener: &TcpListener, local: Option<RawFd>, deadline: Instant) -> io::Result<()> {
        if !self.announced || self.listener.is_some() || !self.verified_stop {
            return Err(bad());
        }
        let ms = wait_ms(deadline.saturating_duration_since(Instant::now()));
        wait(listener, &self.channel, local, ms)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::epoch::{StopPoll, StopState};
    use std::{
        io::Write,
        net::{Shutdown, TcpStream},
    };

    fn listener() -> TcpListener {
        let l = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        l.set_nonblocking(true).unwrap();
        l
    }

    #[test]
    fn idle_wait_is_bounded_by_both_recheck_and_epoch_deadline() {
        assert_eq!(wait_ms(Duration::ZERO), 0);
        assert_eq!(wait_ms(Duration::from_millis(17)), 17);
        assert_eq!(wait_ms(Duration::MAX), 500);
        let l = listener();
        let (_parent, channel) = UnixStream::pair().unwrap();
        assert!(!wait(&l, &channel, None, 0).unwrap());
        let e = Epoch {
            listener: None,
            channel,
            nonce: [1; 32],
            announced: true,
            verified_stop: false,
            stop: StopState::default(),
        };
        assert!(e.wait_idle(&l, None, Instant::now()).is_err());
    }

    #[test]
    fn wakeup_preserves_queued_http_and_partial_stop_for_the_owner() {
        let l = listener();
        let (mut parent, channel) = UnixStream::pair().unwrap();
        let mut stop = StopState::default();
        let nonce = [3; 32];
        let _client = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        assert!(wait(&l, &channel, None, 0).unwrap());
        parent.write_all(b"R").unwrap();
        assert!(wait(&l, &channel, None, 0).unwrap());
        assert_eq!(stop.poll(&channel, &nonce).unwrap(), StopPoll::Pending);
        // The waiter accepted no connection. Only StopState read the byte.
        l.accept().unwrap();
        assert!(!wait(&l, &channel, None, 0).unwrap());
        parent.write_all(b"VS1").unwrap();
        parent.write_all(&nonce).unwrap();
        parent.shutdown(Shutdown::Write).unwrap();
        assert!(wait(&l, &channel, None, 0).unwrap());
        assert_eq!(stop.poll(&channel, &nonce).unwrap(), StopPoll::Stop);
    }

    #[test]
    fn a_partial_stop_alone_wakes_the_listener_without_admitting_work() {
        let l = listener();
        let (mut parent, channel) = UnixStream::pair().unwrap();
        let mut e = Epoch {
            listener: None,
            channel,
            nonce: [9; 32],
            announced: true,
            verified_stop: true,
            stop: StopState::default(),
        };
        parent.write_all(b"RV").unwrap();
        assert!(wait(&l, &e.channel, None, 0).unwrap());
        e.wait_idle(&l, None, Instant::now() + RECHECK).unwrap();
        assert_eq!(e.poll_stop().unwrap(), StopPoll::Pending);
        assert_eq!(l.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        drop(parent);
        assert!(e.poll_stop().is_err());
    }

    #[test]
    fn unexpected_operator_eof_wakes_owner_and_fails_closed() {
        let l = listener();
        let (parent, channel) = UnixStream::pair().unwrap();
        drop(parent);
        assert!(wait(&l, &channel, None, 0).unwrap());
        assert!(StopState::default().poll(&channel, &[1; 32]).is_err());
    }
}
