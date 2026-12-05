//! Spawning and controlling the capture worker process.

use std::io::{BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::DaemonOptions;

/// Daemon-side control connection to one worker.
struct ControlClient {
    reader: BufReader<UnixStream>,
    writer: UnixStream,
}

impl ControlClient {
    fn from_stream(stream: UnixStream) -> Result<Self, String> {
        // A worker that stops reading must not hang the API request thread.
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|error| format!("cannot set the worker write timeout: {error}"))?;
        let writer = stream
            .try_clone()
            .map_err(|error| format!("cannot clone the worker control socket: {error}"))?;
        Ok(Self {
            reader: BufReader::new(stream),
            writer,
        })
    }

    fn read_line(&mut self, timeout: Duration) -> Result<Value, String> {
        self.reader
            .get_ref()
            .set_read_timeout(Some(timeout))
            .map_err(|error| format!("cannot set the worker read timeout: {error}"))?;
        let mut line = String::new();
        let read = self
            .reader
            .read_line(&mut line)
            .map_err(|error| format!("cannot read from the worker control channel: {error}"))?;
        if read == 0 {
            return Err("capture worker closed the control channel".to_string());
        }
        serde_json::from_str(line.trim()).map_err(|error| {
            format!("invalid JSON from the capture worker control channel: {error}")
        })
    }

    fn rpc(
        &mut self,
        request_id: u64,
        request: &Value,
        timeout: Duration,
    ) -> Result<Value, String> {
        let mut line = serde_json::to_vec(request)
            .map_err(|error| format!("cannot serialise a worker request: {error}"))?;
        line.push(b'\n');
        self.writer
            .write_all(&line)
            .and_then(|()| self.writer.flush())
            .map_err(|error| {
                format!(
                    "cannot write to the worker control channel within 5s: {error}; the worker \
                     may not be reading control messages"
                )
            })?;

        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(format!(
                    "capture worker did not answer request {request_id} within {:?}",
                    timeout
                ));
            }
            let response = self.read_line(remaining)?;
            match response.get("request_id").and_then(Value::as_u64) {
                Some(id) if id == request_id => return Ok(response),
                Some(stale) => {
                    // The previous request timed out; its response is no longer
                    // actionable and must not be mistaken for this one.
                    eprintln!(
                        "warning: discarding stale worker control response for request {stale} \
                         while waiting for {request_id}"
                    );
                }
                None => return Ok(response),
            }
        }
    }
}

/// One running capture worker process.
pub struct Worker {
    child: Child,
    pub pid: u32,
    control: ControlClient,
    next_request_id: u64,
}

impl Worker {
    /// Starts the capture CLI as a supervised child and waits for its `ready`
    /// message, which is sent only after setup succeeds (or after every
    /// multi-port worker has been prepared).
    ///
    /// The daemon calls this from its long-lived supervisor thread: Linux ties
    /// `PR_SET_PDEATHSIG` to the parent *thread*, so spawning from a short-lived
    /// API connection thread would terminate the worker with the response.
    pub fn spawn(
        options: &DaemonOptions,
        config_path: &Path,
        session_id: &str,
    ) -> Result<Self, String> {
        let (parent_stream, child_stream) = UnixStream::pair()
            .map_err(|error| format!("cannot create the worker control socketpair: {error}"))?;

        let child_fd = child_stream.as_raw_fd();
        clear_close_on_exec(child_fd)?;

        let worker_bin = worker_binary(options)?;
        let mut command = Command::new(&worker_bin);
        command
            .arg("capture")
            .arg("--config")
            .arg(config_path)
            .arg("--session-id")
            .arg(session_id)
            .arg("--daemon-session")
            .arg("--control-fd")
            .arg(child_fd.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());

        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                return Err(format!(
                    "cannot start the capture worker {}: {error}",
                    worker_bin.display()
                ));
            }
        };
        // The child inherited its descriptor across exec; close the parent copy.
        drop(child_stream);

        let mut control = match ControlClient::from_stream(parent_stream) {
            Ok(control) => control,
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        };

        let ready = match control.read_line(Duration::from_secs(30)) {
            Ok(value) => value,
            Err(error) => {
                let status = child.try_wait().ok().flatten();
                let _ = child.kill();
                let _ = child.wait();
                return Err(match status {
                    Some(status) => format!("{error}; worker exited with {status}"),
                    None => error,
                });
            }
        };

        match ready.get("event").and_then(Value::as_str) {
            Some("ready") => {}
            Some("error") => {
                let message = ready
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("capture worker failed before starting")
                    .to_string();
                let _ = child.kill();
                let _ = child.wait();
                return Err(message);
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(
                    "capture worker sent an unexpected first control message; expected `ready`"
                        .to_string(),
                );
            }
        }

        Ok(Self {
            pid: child.id(),
            child,
            control,
            next_request_id: 1,
        })
    }

    pub fn request_stop(&mut self) {
        let request_id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1);
        let _ = self.control.rpc(
            request_id,
            &json!({ "op": "stop", "request_id": request_id }),
            Duration::from_secs(2),
        );
        // SIGTERM is the documented cooperative stop signal; the worker's
        // handler finalises files and exits 0. Sending it after the control
        // message is harmless if the worker already started stopping.
        unsafe {
            libc::kill(self.pid as libc::pid_t, libc::SIGTERM);
        }
    }

    pub fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
        self.child.try_wait()
    }

    /// Waits for exit without another blocking signal, polling every 50 ms.
    pub fn wait_until(&mut self, timeout: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return Some(status),
                Ok(None) => {}
                Err(error) => {
                    eprintln!("warning: cannot poll the capture worker: {error}");
                }
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Sends a reload with a request id and an absolute deadline.
    ///
    /// The worker refuses to apply the configuration after `deadline_ms`, so a
    /// request the API already gave up on cannot silently change the running
    /// session later.
    pub fn rpc_reload(
        &mut self,
        config: &str,
        deadline_ms: u64,
        timeout: Duration,
    ) -> Result<Value, String> {
        let request_id = self.next_request_id;
        self.next_request_id = self.next_request_id.wrapping_add(1);
        self.control.rpc(
            request_id,
            &json!({
                "op": "reload",
                "config": config,
                "request_id": request_id,
                "deadline_ms": deadline_ms,
            }),
            timeout,
        )
    }
}

fn worker_binary(options: &DaemonOptions) -> Result<PathBuf, String> {
    if let Some(path) = options.worker_bin.as_ref() {
        return Ok(path.clone());
    }
    if let Ok(path) = std::env::var("NSM_CAP_WORKER_BIN") {
        if !path.is_empty() {
            return Ok(PathBuf::from(path));
        }
    }
    let current = std::env::current_exe()
        .map_err(|error| format!("cannot locate the nsm-capd executable: {error}"))?;
    let parent = current
        .parent()
        .ok_or_else(|| "nsm-capd executable has no parent directory".to_string())?;
    Ok(parent.join("nsm-cap"))
}

fn clear_close_on_exec(fd: std::os::fd::RawFd) -> Result<(), String> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(format!(
            "cannot read the worker control descriptor flags: {}",
            std::io::Error::last_os_error()
        ));
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) } < 0 {
        return Err(format!(
            "cannot pass the worker control descriptor across exec: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}
