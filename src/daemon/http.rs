//! Minimal HTTP/1.1 server over the daemon's Unix socket.
//!
//! Only `GET`, `POST` and `PUT` with a `Content-Length` body are supported; the
//! API is local and the payloads are small. Connections are closed after one
//! response (`Connection: close`), which keeps the parser simple and avoids
//! keep-alive state between API calls.

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::Duration;

use super::{api, ApiError, Daemon};
use crate::stage1::control::MAX_MESSAGE_BYTES;

const MAX_HEADER_BYTES: usize = 64 * 1024;
// Kept equal to the control-channel message limit so every accepted
// configuration body can be forwarded to the worker.
const MAX_BODY_BYTES: usize = MAX_MESSAGE_BYTES;

pub struct Request {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
}

pub struct Response {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl Response {
    pub fn json(status: u16, value: &serde_json::Value) -> Self {
        Self {
            status,
            content_type: "application/json",
            body: serde_json::to_vec(value).unwrap_or_default(),
        }
    }
}

pub fn serve_connection(daemon: Arc<Daemon>, mut stream: UnixStream) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));

    if !peer_allowed(&stream) {
        let response = error_response(ApiError::new(
            403,
            "invalid_config",
            "this socket only accepts connections from the user that started nsm-capd (or root)",
        ));
        let _ = write_response(&mut stream, &response);
        return;
    }

    let request = match read_request(&mut stream) {
        Ok(request) => request,
        Err(message) => {
            let response = error_response(ApiError::new(400, "invalid_config", message));
            let _ = write_response(&mut stream, &response);
            return;
        }
    };

    let response = api::route(&daemon, &request);
    let _ = write_response(&mut stream, &response);
}

pub fn error_response(error: ApiError) -> Response {
    let mut error_body = serde_json::json!({
        "code": error.code,
        "message": error.message,
    });
    if let Some(details) = error.details {
        error_body["details"] = details;
    }
    Response::json(error.status, &serde_json::json!({ "error": error_body }))
}

fn peer_allowed(stream: &UnixStream) -> bool {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut credentials as *mut _ as *mut libc::c_void,
            &mut length,
        )
    };
    if rc != 0 {
        return false;
    }
    let current = unsafe { libc::geteuid() };
    credentials.uid == 0 || credentials.uid == current
}

fn read_request(stream: &mut UnixStream) -> Result<Request, String> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end;

    loop {
        let read = stream
            .read(&mut chunk)
            .map_err(|error| format!("cannot read the HTTP request: {error}"))?;
        if read == 0 {
            return Err("connection closed before the HTTP headers were complete".to_string());
        }
        buffer.extend_from_slice(&chunk[..read]);
        if buffer.len() > MAX_HEADER_BYTES {
            return Err("HTTP request headers exceed 64 KiB".to_string());
        }
        if let Some(position) = find(&buffer, b"\r\n\r\n") {
            header_end = position + 4;
            break;
        }
        if let Some(position) = find(&buffer, b"\n\n") {
            header_end = position + 2;
            break;
        }
    }

    let header_text = String::from_utf8_lossy(&buffer[..header_end]).into_owned();
    let mut lines = header_text.split('\n');
    let request_line = lines
        .next()
        .ok_or_else(|| "the HTTP request has no request line".to_string())?
        .trim_end_matches('\r');
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| "the HTTP request line has no method".to_string())?
        .to_ascii_uppercase();
    let path = parts
        .next()
        .ok_or_else(|| "the HTTP request line has no path".to_string())?
        .to_string();

    let mut content_length = 0usize;
    for line in lines {
        let line = line.trim_end_matches('\r');
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("content-length") {
            content_length = value
                .trim()
                .parse::<usize>()
                .map_err(|_| "invalid Content-Length header".to_string())?;
        }
    }
    if content_length > MAX_BODY_BYTES {
        return Err("HTTP request body exceeds 2 MiB".to_string());
    }

    let body_start = header_end;
    while buffer.len() < body_start + content_length {
        let read = stream
            .read(&mut chunk)
            .map_err(|error| format!("cannot read the HTTP request body: {error}"))?;
        if read == 0 {
            return Err("connection closed before the HTTP request body was complete".to_string());
        }
        buffer.extend_from_slice(&chunk[..read]);
    }

    Ok(Request {
        method,
        path,
        body: buffer[body_start..body_start + content_length].to_vec(),
    })
}

fn write_response(stream: &mut UnixStream, response: &Response) -> std::io::Result<()> {
    let reason = match response.status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        422 => "Unprocessable Entity",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Unknown",
    };
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.status,
        reason,
        response.content_type,
        response.body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(&response.body)?;
    stream.flush()
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}
