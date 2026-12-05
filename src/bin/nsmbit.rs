//! Deprecated compatibility wrapper for the historical `nsmbit` binary name.
//!
//! The current component name is `nsm-cap`. This wrapper runs exactly the same
//! code so existing scripts and the stage-0..4 checks keep working; new
//! deployments should use `nsm-cap` and `nsm-capd`.

#[path = "../capture_app.rs"]
mod app;

fn main() {
    app::main();
}
