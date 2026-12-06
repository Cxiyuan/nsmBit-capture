//! Worker side of the `nsm-capd` control channel.
//!
//! The daemon and its worker are separate processes connected by a Unix
//! `socketpair(2)` created before `exec`. Messages are newline-delimited JSON:
//!
//! ```text
//! worker -> daemon  {"event":"ready", ...} / {"event":"error", ...}
//! daemon -> worker  {"op":"reload","config":"<toml>"} / {"op":"stop"}
//! worker -> daemon  {"ok":true,"applied":[...],"restart_required":[...]}
//!                   {"ok":false,"code":"...","message":"..."}
//! ```
//!
//! The worker never blocks on the channel: the descriptor is non-blocking and
//! is only serviced after a bounded ring-buffer batch, so a slow or dead daemon
//! cannot stop capture. A closed channel is a hard error: the worker finalises
//! its files and exits instead of continuing as an unobserved orphan. The
//! daemon additionally sets `PR_SET_PDEATHSIG` in the worker, so a daemon crash
//! does not leave capture running.

use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

use serde_json::Value;

use crate::error::{internal, io as io_error, ProbeError};

/// Maximum control message size. Kept equal to the HTTP body limit so a
/// configuration accepted by `PUT /config` can always be sent to the worker.
pub const MAX_MESSAGE_BYTES: usize = 2 * 1024 * 1024;

pub struct ControlChannel {
    fd: OwnedFd,
    pending: Vec<u8>,
    discarding_oversized: bool,
}

/// Current UNIX epoch time in milliseconds, used for request deadlines.
pub fn unix_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

impl ControlChannel {
    /// Wraps the inherited descriptor as a non-blocking, close-on-exec fd.
    pub fn from_raw_fd(fd: RawFd) -> Result<Self, ProbeError> {
        if fd < 0 {
            return Err(internal(format!(
                "--control-fd must be a non-negative file descriptor, got {fd}"
            )));
        }
        // SAFETY: the daemon passed this descriptor to the worker across exec;
        // ownership is transferred to this process exactly once.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        set_flags(&owned)?;
        Ok(Self {
            fd: owned,
            pending: Vec::new(),
            discarding_oversized: false,
        })
    }

    pub fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Reads every complete newline-delimited JSON message currently queued.
    pub fn take_messages(&mut self) -> Result<Vec<Value>, ProbeError> {
        let mut chunk = [0u8; 8192];
        loop {
            let read =
                unsafe { libc::read(self.fd.as_raw_fd(), chunk.as_mut_ptr().cast(), chunk.len()) };
            if read > 0 {
                self.pending.extend_from_slice(&chunk[..read as usize]);
                if self.discarding_oversized {
                    if let Some(position) = self.pending.iter().position(|byte| *byte == b'\n') {
                        self.pending.drain(..=position);
                        self.discarding_oversized = false;
                    } else {
                        self.pending.clear();
                    }
                    continue;
                }
                if self.pending.len() > MAX_MESSAGE_BYTES {
                    if let Some(position) = self.pending.iter().position(|byte| *byte == b'\n') {
                        self.pending.drain(..=position);
                    } else {
                        self.pending.clear();
                        self.discarding_oversized = true;
                    }
                    // Reject only this message. Never terminate a running
                    // capture because one control request was too large.
                    eprintln!(
                        "warning: discarded a control message larger than the {MAX_MESSAGE_BYTES}-byte \
                         protocol limit; capture continues"
                    );
                    continue;
                }
                continue;
            }
            if read == 0 {
                return Err(io_error(
                    "control channel closed by nsm-capd; stopping the capture worker",
                ));
            }
            let error = std::io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::EAGAIN) => break,
                Some(libc::EINTR) => continue,
                _ => {
                    return Err(io_error(format!(
                        "cannot read from the control channel: {error}"
                    )));
                }
            }
        }

        let mut messages = Vec::new();
        while let Some(position) = self.pending.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = self.pending.drain(..=position).collect();
            let line = &line[..line.len().saturating_sub(1)];
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let value: Value = match serde_json::from_slice(line) {
                Ok(value) => value,
                Err(error) => {
                    // A malformed request must not take down capture; skip the
                    // line and keep the current configuration.
                    eprintln!(
                        "warning: ignoring invalid JSON on the control channel: {error}; capture \
                         continues"
                    );
                    continue;
                }
            };
            messages.push(value);
        }
        Ok(messages)
    }

    /// Sends one JSON message followed by a newline, retrying on EAGAIN.
    pub fn send(&mut self, value: &Value) -> Result<(), ProbeError> {
        let mut line = serde_json::to_vec(value)
            .map_err(|error| internal(format!("cannot serialise a control message: {error}")))?;
        line.push(b'\n');
        let mut written = 0usize;
        while written < line.len() {
            let rc = unsafe {
                libc::write(
                    self.fd.as_raw_fd(),
                    line[written..].as_ptr().cast(),
                    line.len() - written,
                )
            };
            if rc > 0 {
                written += rc as usize;
                continue;
            }
            if rc == 0 {
                return Err(io_error("control channel closed while writing to nsm-capd"));
            }
            let error = std::io::Error::last_os_error();
            match error.raw_os_error() {
                Some(libc::EAGAIN) => {
                    let mut pollfd = libc::pollfd {
                        fd: self.fd.as_raw_fd(),
                        events: libc::POLLOUT,
                        revents: 0,
                    };
                    let rc = unsafe { libc::poll(&mut pollfd, 1, 100) };
                    if rc < 0 {
                        let error = std::io::Error::last_os_error();
                        if error.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        return Err(io_error(format!(
                            "cannot wait for the control channel: {error}"
                        )));
                    }
                    if rc == 0 {
                        return Err(io_error(
                            "nsm-capd did not drain the control channel within 100ms",
                        ));
                    }
                }
                Some(libc::EINTR) => continue,
                _ => {
                    return Err(io_error(format!(
                        "cannot write to the control channel: {error}"
                    )));
                }
            }
        }
        Ok(())
    }
}

fn set_flags(fd: &OwnedFd) -> Result<(), ProbeError> {
    let raw = fd.as_raw_fd();
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0 {
        return Err(io_error(format!(
            "cannot read control channel flags: {}",
            std::io::Error::last_os_error()
        )));
    }
    if unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io_error(format!(
            "cannot make the control channel non-blocking: {}",
            std::io::Error::last_os_error()
        )));
    }
    let descriptor_flags = unsafe { libc::fcntl(raw, libc::F_GETFD) };
    if descriptor_flags < 0 {
        return Err(io_error(format!(
            "cannot read control channel descriptor flags: {}",
            std::io::Error::last_os_error()
        )));
    }
    if unsafe { libc::fcntl(raw, libc::F_SETFD, descriptor_flags | libc::FD_CLOEXEC) } < 0 {
        return Err(io_error(format!(
            "cannot set close-on-exec on the control channel: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}
