//! HTTP routing for the nsm-cap management API (`/nsm-cap/v1/...`).

use std::io::Write;
use std::path::Path;

use serde_json::{json, Value};

use crate::private_file;

use super::http::{error_response, Request, Response};
use super::{ApiError, Daemon, ReloadResult};

pub fn route(daemon: &Daemon, request: &Request) -> Response {
    match (request.method.as_str(), request.path.as_str()) {
        ("GET", "/nsm-cap/v1/status") => Response::json(200, &daemon.status_json()),
        ("GET", "/nsm-cap/v1/version") => Response::json(200, &daemon.version_json()),
        ("POST", "/nsm-cap/v1/capture/start") => result(daemon.start()),
        ("POST", "/nsm-cap/v1/capture/stop") => result(daemon.stop()),
        ("POST", "/nsm-cap/v1/capture/restart") => result(daemon.restart()),
        ("GET", "/nsm-cap/v1/config") => match daemon.read_config_text() {
            Ok(text) => Response {
                status: 200,
                content_type: "application/toml",
                body: text.into_bytes(),
            },
            Err(error) => error_response(error),
        },
        ("PUT", "/nsm-cap/v1/config") => put_config(daemon, &request.body),
        ("POST", "/nsm-cap/v1/reload") => reload(daemon),
        _ => error_response(ApiError::not_found(format!(
            "no API route for {} {}",
            request.method, request.path
        ))),
    }
}

fn result(outcome: Result<Value, ApiError>) -> Response {
    match outcome {
        Ok(value) => Response::json(200, &value),
        Err(error) => error_response(error),
    }
}

fn reload(daemon: &Daemon) -> Response {
    let _guard = daemon.lock_config_write();
    let text = match daemon.read_config_text() {
        Ok(text) => text,
        Err(error) => return error_response(error),
    };
    match daemon.reload_text(&text) {
        Ok(outcome) => reload_response(daemon, outcome),
        Err(error) => error_response(error),
    }
}

fn reload_response(daemon: &Daemon, outcome: ReloadResult) -> Response {
    if !outcome.restart_required.is_empty() {
        return error_response(ApiError::restart_required(outcome.restart_required));
    }
    Response::json(
        200,
        &json!({
            "applied": outcome.applied,
            "restart_required": Vec::<String>::new(),
            "session": session_value(daemon),
        }),
    )
}

fn session_value(daemon: &Daemon) -> Value {
    daemon
        .status_json()
        .get("session")
        .cloned()
        .unwrap_or(Value::Null)
}

fn put_config(daemon: &Daemon, body: &[u8]) -> Response {
    let _guard = daemon.lock_config_write();
    let text = match std::str::from_utf8(body) {
        Ok(text) => text,
        Err(_) => {
            return error_response(ApiError::invalid_config(
                "request body must be UTF-8 TOML",
            ));
        }
    };

    if let Err(error) = daemon.validate_config(text) {
        return error_response(error);
    }
    let path = daemon.options.config_path.as_path();
    if let Err(error) = check_config_target(path) {
        return error_response(error);
    }

    let old_text = std::fs::read_to_string(path).ok();
    let (mut temp_file, temp_path) = match private_file::create_private_temp(path) {
        Ok(pair) => pair,
        Err(error) => {
            return error_response(ApiError::internal(format!(
                "cannot create the configuration temporary file: {error}"
            )));
        }
    };
    let write_result = temp_file
        .write_all(body)
        .and_then(|()| temp_file.flush())
        .and_then(|()| temp_file.sync_all());
    drop(temp_file);
    if let Err(error) = write_result {
        let _ = std::fs::remove_file(&temp_path);
        return error_response(ApiError::internal(format!(
            "cannot write the configuration temporary file: {error}"
        )));
    }

    let outcome = match daemon.reload_text(text) {
        Ok(outcome) => outcome,
        Err(error) => {
            // Invalid config or a failed hot reload: the temp file is dropped
            // and the old file/runtime configuration stay untouched.
            let _ = std::fs::remove_file(&temp_path);
            return error_response(error);
        }
    };

    if let Err(error) = std::fs::rename(&temp_path, path) {
        let _ = std::fs::remove_file(&temp_path);
        // The hot update already reached the worker. Roll it back with the old
        // text so the runtime never runs a configuration that is not on disk.
        if let Some(old) = old_text.as_deref() {
            let _ = daemon.reload_text(old);
        }
        return error_response(ApiError::internal(format!(
            "cannot atomically replace {}: {error}; the previous configuration was restored on a \
             best-effort basis and no new session was started",
            path.display()
        )));
    }

    if !outcome.restart_required.is_empty() {
        return error_response(ApiError::restart_required(outcome.restart_required));
    }
    Response::json(
        200,
        &json!({
            "applied": outcome.applied,
            "restart_required": Vec::<String>::new(),
            "session": session_value(daemon),
        }),
    )
}

fn check_config_target(path: &Path) -> Result<(), ApiError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            let file_type = metadata.file_type();
            if file_type.is_symlink() {
                return Err(ApiError::invalid_config(format!(
                    "configuration path {} is a symbolic link; choose a regular file",
                    path.display()
                )));
            }
            if metadata.is_dir() {
                return Err(ApiError::invalid_config(format!(
                    "configuration path {} is a directory; pass a file path",
                    path.display()
                )));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(ApiError::internal(format!(
                "cannot inspect configuration path {}: {error}",
                path.display()
            )));
        }
    }
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    if !parent.is_dir() {
        return Err(ApiError::invalid_config(format!(
            "configuration directory {} does not exist",
            parent.display()
        )));
    }
    Ok(())
}
