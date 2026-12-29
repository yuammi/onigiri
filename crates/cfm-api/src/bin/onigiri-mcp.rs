//! `onigiri-mcp` — standalone native Rust stdio MCP server for Claude Code, Cursor, and Codex.
//!
//! Environment variables:
//! - `ONIGIRI_API_URL` (optional, default `http://127.0.0.1:47321`; strictly loopback-only)
//! - `ONIGIRI_API_KEY` (required scoped Agent Key `oni_ak_...`)

use std::process::ExitCode;

use cfm_api::mcp::{serve_stdio, LoopbackApiTarget};
use cfm_app::DEFAULT_LOCAL_API_PORT;
use tokio::io::BufReader;

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let default_url = format!("http://127.0.0.1:{DEFAULT_LOCAL_API_PORT}");
    let api_url = std::env::var("ONIGIRI_API_URL").unwrap_or(default_url);
    let api_key = std::env::var("ONIGIRI_API_KEY").unwrap_or_default();

    let target = match LoopbackApiTarget::parse(&api_url, api_key) {
        Ok(t) => t,
        Err(msg) => {
            eprintln!("onigiri-mcp configuration error: {msg}");
            return ExitCode::from(2);
        }
    };

    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    if let Err(err) = serve_stdio(&target, stdin, stdout).await {
        eprintln!("onigiri-mcp I/O error: {err}");
        return ExitCode::from(1);
    }

    ExitCode::SUCCESS
}
