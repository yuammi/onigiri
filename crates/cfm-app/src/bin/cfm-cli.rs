//! Headless opaque-box JSON CLI driver (`cfm-cli`) powered by [`cfm_app::AppContext`].
//!
//! Modes:
//! - `cfm-cli [--data-dir <PATH>] [--exe-dir <PATH>] exec <command_name> [--input '<json>']`
//! - `cfm-cli [--data-dir <PATH>] [--exe-dir <PATH>] session`
//!
//! INVARIANT: `stdout` carries STRICTLY single-line JSON envelopes; zero log lines ever go to `stdout`.

use std::io::{BufRead as _, Read};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use cfm_app::{
    AppContext, AppInitOptions, CloneProfileOptions, CreateProfileRequest,
    ExportProfileArchiveOptions, LaunchOptions, ListProfilesFilter, UpdateProfileRequest,
    UpdateSettingsPatch, UpsertGroupRequest, UpsertProfileAccountRequest, UpsertProxyRequest,
    UpsertTagRequest,
};
use cfm_domain::models::{ChromiumDialect, CookieFormat, CookieImportMode, EngineKind, TargetOs};
use cfm_domain::{AppError, AppResult, ErrorCode};
use serde::de::DeserializeOwned;
use serde_json::{json, Map, Value};
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, Mutex as AsyncMutex};
use tokio::task::JoinSet;
use uuid::Uuid;

enum CliMode {
    Help,
    Exec {
        command: String,
        input: Option<String>,
        engine: Option<EngineKind>,
        cdp: bool,
    },
    Session,
}

const CLI_USAGE: &str = "\
Usage:
  cfm-cli [--data-dir <PATH>] [--exe-dir <PATH>] exec <command> [--input '<json>'] [--engine <camoufox|chromium>] [--cdp]
  cfm-cli [--data-dir <PATH>] session

Options:
  --data-dir <PATH>              Override data root directory
  --exe-dir <PATH>               Override executable directory (for portable.flag detection)
  --input <JSON|->               JSON arguments for exec mode ('-' reads from stdin)
  --engine <camoufox|chromium>   Optional engine_kind override for exec create_profile / kernel commands
  --cdp                          Optional cdp_enabled=true override for exec create_profile
  -h, --help                     Show this help message and exit";

struct ParsedArgs {
    data_dir: Option<PathBuf>,
    exe_dir: Option<PathBuf>,
    mode: CliMode,
}

#[tokio::main]
async fn main() -> ExitCode {
    let parsed = match parse_cli_args(std::env::args().skip(1)) {
        Ok(p) => p,
        Err(err) => {
            emit_exec_error(&err);
            return ExitCode::FAILURE;
        }
    };

    if matches!(parsed.mode, CliMode::Help) {
        println!("{CLI_USAGE}");
        return ExitCode::SUCCESS;
    }

    let init_opts = AppInitOptions {
        cli_data_dir: parsed.data_dir,
        exe_dir_override: parsed.exe_dir,
        enable_file_logging: true,
        log_to_stderr: false,
    };

    let ctx = match AppContext::open(init_opts) {
        Ok(c) => c,
        Err(err) => {
            emit_exec_error(&err);
            return ExitCode::FAILURE;
        }
    };

    match parsed.mode {
        CliMode::Help => ExitCode::SUCCESS,
        CliMode::Exec {
            command,
            input,
            engine,
            cdp,
        } => run_exec(ctx, &command, input, engine, cdp).await,
        CliMode::Session => run_session(ctx).await,
    }
}

async fn run_exec(
    ctx: Arc<AppContext>,
    command: &str,
    input: Option<String>,
    engine: Option<EngineKind>,
    cdp: bool,
) -> ExitCode {
    let mut raw_args = match resolve_exec_input(input) {
        Ok(v) => v,
        Err(err) => {
            let _ = ctx.shutdown().await;
            emit_exec_error(&err);
            return ExitCode::FAILURE;
        }
    };
    apply_exec_flag_overrides(command, &mut raw_args, engine, cdp);

    let result = dispatch_command(Arc::clone(&ctx), command, raw_args).await;
    let _ = ctx.shutdown().await;

    match result {
        Ok(data) => {
            let line = serde_json::to_string(&json!({ "ok": true, "data": data }))
                .unwrap_or_else(|_| "{\"ok\":true,\"data\":null}".to_string());
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            emit_exec_error(&err);
            ExitCode::FAILURE
        }
    }
}

async fn run_session(ctx: Arc<AppContext>) -> ExitCode {
    let stdout = Arc::new(AsyncMutex::new(tokio::io::stdout()));
    // Read stdin on a dedicated OS thread rather than `tokio::io::stdin()` (which uses
    // `spawn_blocking` and blocks Tokio Runtime shutdown indefinitely if SIGTERM/SIGINT
    // arrives while the parent process still holds the stdin pipe open).
    let (line_tx, mut line_rx) = mpsc::channel::<std::io::Result<String>>(64);
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let locked = stdin.lock();
        for line in locked.lines() {
            if line_tx.blocking_send(line).is_err() {
                break;
            }
        }
    });
    let mut in_flight: JoinSet<()> = JoinSet::new();

    #[cfg(unix)]
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();

    let mut terminated_by_signal = false;

    loop {
        // Reap any completed tasks without blocking the stdin reader
        while in_flight.try_join_next().is_some() {}

        let next_line = {
            #[cfg(unix)]
            {
                tokio::select! {
                    biased;
                    _ = tokio::signal::ctrl_c() => {
                        terminated_by_signal = true;
                        break;
                    }
                    _ = async {
                        if let Some(ref mut s) = sigterm {
                            let _ = s.recv().await;
                        } else {
                            std::future::pending::<()>().await;
                        }
                    } => {
                        terminated_by_signal = true;
                        break;
                    }
                    line = line_rx.recv() => line,
                }
            }
            #[cfg(not(unix))]
            {
                tokio::select! {
                    biased;
                    _ = tokio::signal::ctrl_c() => {
                        terminated_by_signal = true;
                        break;
                    }
                    line = line_rx.recv() => line,
                }
            }
        };

        let line = match next_line {
            Some(Ok(l)) => l,
            Some(Err(_)) | None => break, // EOF or stdin error
        };

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let parsed_val: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                let err = AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "request")
                    .with_param("reason", "invalid_json");
                write_session_line(
                    &stdout,
                    &json!({ "id": Value::Null, "ok": false, "error": err }),
                )
                .await;
                continue;
            }
        };

        let Some(obj) = parsed_val.as_object() else {
            let err = AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "request")
                .with_param("reason", "must_be_object");
            write_session_line(
                &stdout,
                &json!({ "id": Value::Null, "ok": false, "error": err }),
            )
            .await;
            continue;
        };

        let id = obj.get("id").cloned().unwrap_or(Value::Null);
        let Some(cmd) = obj
            .get("cmd")
            .and_then(Value::as_str)
            .map(ToString::to_string)
        else {
            let err = AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "cmd")
                .with_param("reason", "missing_command");
            write_session_line(&stdout, &json!({ "id": id, "ok": false, "error": err })).await;
            continue;
        };
        let args = obj
            .get("args")
            .cloned()
            .filter(|v| !v.is_null())
            .unwrap_or_else(|| Value::Object(Map::new()));

        if cmd == "shutdown" {
            // 1. Cancel any active downloads/monitors immediately so stalled downloads unblock.
            ctx.cancel_active_downloads().await;
            // 2. Drain all pipelined in-flight commands (periodically re-cancelling any download
            //    that registered its token right after the initial cancel) before final teardown.
            drain_in_flight_cancelling_downloads(&ctx, &mut in_flight).await;
            // 3. Final engine shutdown AFTER all in-flight tasks finish so zero browsers/leases
            //    spawned by pipelined commands can survive exit.
            let _ = ctx.shutdown().await;
            write_session_line(
                &stdout,
                &json!({ "id": id, "ok": true, "data": Value::Null }),
            )
            .await;
            return ExitCode::SUCCESS;
        }

        // Spawn every non-shutdown command concurrently so cancel_kernel_download & poll_events
        // execute immediately even while download_kernel or check_all_proxies is in progress.
        let ctx_cloned = Arc::clone(&ctx);
        let stdout_cloned = Arc::clone(&stdout);
        in_flight.spawn(async move {
            let payload = match dispatch_command(ctx_cloned, &cmd, args).await {
                Ok(data) => json!({ "id": id, "ok": true, "data": data }),
                Err(err) => json!({ "id": id, "ok": false, "error": err }),
            };
            write_session_line(&stdout_cloned, &payload).await;
        });
    }

    if terminated_by_signal {
        // On SIGINT/SIGTERM: immediately cancel stalled downloads and stop all running browsers,
        // proxy bridges, and leases BEFORE draining in-flight tasks with a bounded grace window.
        let _ = ctx.shutdown().await;
        let drained = tokio::time::timeout(
            Duration::from_secs(3),
            drain_in_flight_cancelling_downloads(&ctx, &mut in_flight),
        )
        .await;
        if drained.is_err() {
            in_flight.abort_all();
            while in_flight.join_next().await.is_some() {}
        }
        // Final sweep in case a draining task finished spawning a browser during the grace window.
        let _ = ctx.shutdown().await;
    } else {
        // On clean stdin EOF: drain piped commands so short batch scripts emit all responses
        // before tearing down browsers/leases.
        while in_flight.join_next().await.is_some() {}
        let _ = ctx.shutdown().await;
    }
    ExitCode::SUCCESS
}

async fn drain_in_flight_cancelling_downloads(ctx: &Arc<AppContext>, in_flight: &mut JoinSet<()>) {
    let mut tick = tokio::time::interval(Duration::from_millis(50));
    tick.tick().await; // consume initial immediate tick
    loop {
        tokio::select! {
            joined = in_flight.join_next() => {
                if joined.is_none() {
                    break;
                }
            }
            _ = tick.tick() => {
                ctx.cancel_active_downloads().await;
            }
        }
    }
}

async fn write_session_line(stdout: &Arc<AsyncMutex<tokio::io::Stdout>>, value: &Value) {
    let mut line = serde_json::to_string(value).unwrap_or_else(|_| {
        "{\"id\":null,\"ok\":false,\"error\":{\"code\":\"INTERNAL_ERROR\",\"params\":{\"detail\":\"serialize_response\"}}}".to_string()
    });
    line.push('\n');
    let mut guard = stdout.lock().await;
    let _ = guard.write_all(line.as_bytes()).await;
    let _ = guard.flush().await;
}

fn emit_exec_error(err: &AppError) {
    let line = serde_json::to_string(&json!({ "ok": false, "error": err })).unwrap_or_else(|_| {
        "{\"ok\":false,\"error\":{\"code\":\"INTERNAL_ERROR\",\"params\":{}}}".to_string()
    });
    println!("{line}");
}

fn parse_cli_args<I: IntoIterator<Item = String>>(iter: I) -> AppResult<ParsedArgs> {
    let args: Vec<String> = iter.into_iter().collect();
    let mut data_dir: Option<PathBuf> = None;
    let mut exe_dir: Option<PathBuf> = None;
    let mut input: Option<String> = None;
    let mut engine: Option<EngineKind> = None;
    let mut cdp = false;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if let Some(val) = arg.strip_prefix("--data-dir=") {
            data_dir = Some(PathBuf::from(val));
        } else if arg == "--data-dir" {
            i += 1;
            let val = args.get(i).ok_or_else(|| {
                AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "data_dir")
                    .with_param("reason", "missing_value")
            })?;
            data_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--exe-dir=") {
            exe_dir = Some(PathBuf::from(val));
        } else if arg == "--exe-dir" {
            i += 1;
            let val = args.get(i).ok_or_else(|| {
                AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "exe_dir")
                    .with_param("reason", "missing_value")
            })?;
            exe_dir = Some(PathBuf::from(val));
        } else if let Some(val) = arg.strip_prefix("--input=") {
            input = Some(val.to_string());
        } else if arg == "--input" {
            i += 1;
            let val = args.get(i).ok_or_else(|| {
                AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "input")
                    .with_param("reason", "missing_value")
            })?;
            input = Some(val.clone());
        } else if let Some(val) = arg.strip_prefix("--engine=") {
            engine = Some(EngineKind::parse_str(val)?);
        } else if arg == "--engine" {
            i += 1;
            let val = args.get(i).ok_or_else(|| {
                AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "engine")
                    .with_param("reason", "missing_value")
            })?;
            engine = Some(EngineKind::parse_str(val)?);
        } else if arg == "--cdp" {
            cdp = true;
        } else if arg == "--help" || arg == "-h" {
            return Ok(ParsedArgs {
                data_dir,
                exe_dir,
                mode: CliMode::Help,
            });
        } else if arg.starts_with('-') {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "flag")
                .with_param("reason", "unknown_flag"));
        } else {
            positional.push(arg.clone());
        }
        i += 1;
    }

    let mode = match positional.first().map(String::as_str) {
        Some("session") => CliMode::Session,
        Some("exec") => {
            let cmd = positional.get(1).cloned().ok_or_else(|| {
                AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", "command")
                    .with_param("reason", "missing_command")
            })?;
            CliMode::Exec {
                command: cmd,
                input,
                engine,
                cdp,
            }
        }
        _ => {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", "subcommand")
                .with_param("reason", "expected_exec_or_session"));
        }
    };

    Ok(ParsedArgs {
        data_dir,
        exe_dir,
        mode,
    })
}

fn resolve_exec_input(input: Option<String>) -> AppResult<Value> {
    let Some(raw) = input else {
        return Ok(Value::Object(Map::new()));
    };
    let text = if raw == "-" {
        let mut buf = String::new();
        std::io::stdin().read_to_string(&mut buf).map_err(|_| {
            AppError::new(ErrorCode::IoError)
                .with_param("operation", "read_stdin")
                .with_param("path", "stdin")
        })?;
        buf
    } else {
        raw
    };

    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    serde_json::from_str(trimmed).map_err(|_| {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "input")
            .with_param("reason", "invalid_json")
    })
}

fn apply_exec_flag_overrides(
    command: &str,
    raw_args: &mut Value,
    engine: Option<EngineKind>,
    cdp: bool,
) {
    if engine.is_none() && !cdp {
        return;
    }
    let Some(obj) = raw_args.as_object_mut() else {
        return;
    };
    let target = if command == "create_profile" {
        if let Some(Value::Object(req_obj)) = obj.get_mut("req") {
            req_obj
        } else {
            obj
        }
    } else {
        obj
    };
    if let Some(kind) = engine {
        target.insert(
            "engine_kind".to_string(),
            Value::String(kind.as_str().to_string()),
        );
    }
    if cdp && command == "create_profile" {
        target.insert("cdp_enabled".to_string(), Value::Bool(true));
    }
}

// ============================================================================
// Command Dispatcher (All 75 IPC Commands + poll_events)
// ============================================================================

async fn dispatch_command(ctx: Arc<AppContext>, cmd: &str, raw_args: Value) -> AppResult<Value> {
    let args = normalize_top_level_object(raw_args)?;

    match cmd {
        // --- Session Event Polling ---
        "poll_events" => {
            let limit = optional_u64(&args, &["limit"])?.map(|n| n as usize);
            let events = ctx.events().drain_buffered_limit(limit);
            to_json(events)
        }

        // --- Vault (7) ---
        "get_vault_status" => to_json(ctx.vault_service().get_vault_status()),
        "unlock_vault" => {
            let password = required_string(&args, &["password"])?;
            to_json(ctx.vault_service().unlock_vault(password)?)
        }
        "lock_vault" => to_json(ctx.vault_service().lock_vault()?),
        "enable_master_password" => {
            let password = required_string(&args, &["password"])?;
            to_json(ctx.vault_service().enable_master_password(password)?)
        }
        "change_master_password" => {
            let current = required_string(&args, &["current", "current_password"])?;
            let next = required_string(&args, &["next", "new_password", "next_password"])?;
            to_json(ctx.vault_service().change_master_password(current, next)?)
        }
        "disable_master_password" => {
            let current = required_string(&args, &["current", "password", "current_password"])?;
            to_json(ctx.vault_service().disable_master_password(current)?)
        }
        "set_idle_lock_minutes" => {
            let minutes = optional_u32(&args, &["minutes", "idle_lock_minutes"])?;
            to_json(ctx.vault_service().set_idle_lock_minutes(minutes)?)
        }

        // --- Settings / Bootstrap / GeoIP / Backups (7) ---
        "get_app_bootstrap" => to_json(ctx.settings_service().get_app_bootstrap()?),
        "get_settings" => to_json(ctx.settings_service().get_settings()?),
        "update_settings" => {
            let patch: UpdateSettingsPatch = deserialize_single_dto(&args, "patch")?;
            to_json(ctx.settings_service().update_settings(patch)?)
        }
        "get_geoip_status" => to_json(ctx.settings_service().get_geoip_status()?),
        "import_geoip_mmdb" => {
            let src_path = required_string(&args, &["src_path", "path"])?;
            to_json(ctx.settings_service().import_geoip_mmdb(src_path).await?)
        }
        "list_db_backups" => to_json(ctx.settings_service().list_db_backups()?),
        "create_db_backup_now" => to_json(ctx.settings_service().create_db_backup_now().await?),

        // --- Trash (5) ---
        "list_trash_profiles" => to_json(ctx.trash_service().list_trash_profiles()?),
        "restore_trash_profile" => {
            let id = required_uuid(&args, &["id", "profile_id"])?;
            to_json(ctx.trash_service().restore_trash_profile(id)?)
        }
        "purge_trash_profile" => {
            let id = required_uuid(&args, &["id", "profile_id"])?;
            ctx.trash_service().purge_trash_profile(id)?;
            Ok(Value::Null)
        }
        "empty_trash" => to_json(ctx.trash_service().empty_trash()?),
        "cleanup_expired_trash" => to_json(ctx.trash_service().cleanup_expired_trash()?),

        // --- Extensions (9) ---
        "list_extensions" => to_json(ctx.extension_service().list_extensions()?),
        "import_extension_xpi" => {
            let xpi_path = required_string(&args, &["xpi_path", "path"])?;
            to_json(
                ctx.extension_service()
                    .import_extension_xpi(xpi_path)
                    .await?,
            )
        }
        "import_chromium_extension" => {
            let path = required_string(&args, &["path", "extension_path"])?;
            to_json(
                ctx.extension_service()
                    .import_chromium_extension(path)
                    .await?,
            )
        }
        "set_extension_default" => {
            let id = required_uuid(&args, &["id", "extension_id"])?;
            let enabled = required_bool(&args, &["enabled", "enabled_by_default"])?;
            to_json(ctx.extension_service().set_extension_default(id, enabled)?)
        }
        "set_extension_strict_integrity" => {
            let id = required_uuid(&args, &["id", "extension_id"])?;
            let strict_integrity = required_bool(&args, &["strict_integrity", "strict"])?;
            to_json(
                ctx.extension_service()
                    .set_extension_strict_integrity(id, strict_integrity)?,
            )
        }
        "trust_extension_hash" => {
            let id = required_uuid(&args, &["id", "extension_id"])?;
            to_json(ctx.extension_service().trust_extension_hash(id).await?)
        }
        "verify_extension_integrity" => {
            let id = required_uuid(&args, &["id", "extension_id"])?;
            to_json(
                ctx.extension_service()
                    .verify_extension_integrity(id)
                    .await?,
            )
        }
        "delete_extension" => {
            let id = required_uuid(&args, &["id", "extension_id"])?;
            ctx.extension_service().delete_extension(id)?;
            Ok(Value::Null)
        }
        "set_profile_extensions" => {
            let profile_id = required_uuid(&args, &["profile_id", "id"])?;
            let extension_ids: Vec<Uuid> =
                optional_typed(&args, &["extension_ids"])?.unwrap_or_default();
            let ubo_enabled = optional_bool(&args, &["ubo_enabled"])?;
            to_json(ctx.extension_service().set_profile_extensions(
                profile_id,
                extension_ids,
                ubo_enabled,
            )?)
        }

        // --- Kernels (8) ---
        "list_installed_kernels" => {
            let engine_kind: Option<EngineKind> = optional_typed(&args, &["engine_kind"])?;
            to_json(ctx.kernel_service().list_installed_kernels(engine_kind)?)
        }
        "fetch_remote_kernels" => {
            let mirror_url = optional_string(&args, &["mirror_url"])?;
            let proxy_id = optional_uuid(&args, &["proxy_id"])?;
            let engine_kind: Option<EngineKind> = optional_typed(&args, &["engine_kind"])?;
            let source_repo = optional_string(&args, &["source_repo"])?;
            to_json(
                ctx.kernel_service()
                    .fetch_remote_kernels(mirror_url, proxy_id, engine_kind, source_repo)
                    .await?,
            )
        }
        "download_kernel" => {
            let version = required_string(&args, &["version"])?;
            let mirror_url = optional_string(&args, &["mirror_url"])?;
            let proxy_id = optional_uuid(&args, &["proxy_id"])?;
            let engine_kind: Option<EngineKind> = optional_typed(&args, &["engine_kind"])?;
            let source_repo = optional_string(&args, &["source_repo"])?;
            to_json(
                ctx.kernel_service()
                    .download_kernel(version, mirror_url, proxy_id, engine_kind, source_repo)
                    .await?,
            )
        }
        "cancel_kernel_download" => {
            let version = required_string(&args, &["version"])?;
            to_json(ctx.kernel_service().cancel_kernel_download(version).await)
        }
        "import_offline_kernel" => {
            let zip_path = required_string(&args, &["zip_path", "path"])?;
            let version_override = optional_string(&args, &["version_override", "version"])?;
            let engine_kind: Option<EngineKind> = optional_typed(&args, &["engine_kind"])?;
            let dialect: Option<ChromiumDialect> = optional_typed(&args, &["dialect"])?;
            to_json(
                ctx.kernel_service()
                    .import_offline_kernel(zip_path, version_override, engine_kind, dialect)
                    .await?,
            )
        }
        "register_custom_kernel" => {
            let binary_path = required_string(&args, &["binary_path", "path"])?;
            let dialect: ChromiumDialect = required_typed(&args, &["dialect"])?;
            let label = optional_string(&args, &["label"])?;
            to_json(
                ctx.kernel_service()
                    .register_custom_kernel(binary_path, dialect, label)
                    .await?,
            )
        }
        "set_active_kernel" => {
            let version = required_string(&args, &["version"])?;
            let engine_kind: Option<EngineKind> = optional_typed(&args, &["engine_kind"])?;
            to_json(
                ctx.kernel_service()
                    .set_active_kernel(version, engine_kind)?,
            )
        }
        "delete_kernel" => {
            let version = required_string(&args, &["version"])?;
            ctx.kernel_service().delete_kernel(version)?;
            Ok(Value::Null)
        }

        // --- Proxies (7) ---
        "list_proxies" => to_json(ctx.proxy_service().list_proxies()?),
        "upsert_proxy" => {
            let req: UpsertProxyRequest = deserialize_single_dto(&args, "req")?;
            to_json(ctx.proxy_service().upsert_proxy(req)?)
        }
        "delete_proxy" => {
            let id = required_uuid(&args, &["id", "proxy_id"])?;
            ctx.proxy_service().delete_proxy(id)?;
            Ok(Value::Null)
        }
        "batch_import_proxies" => {
            let raw_text = required_string(&args, &["raw_text", "text"])?;
            to_json(ctx.proxy_service().batch_import_proxies(raw_text)?)
        }
        "check_proxy" => {
            let id = required_uuid(&args, &["id", "proxy_id"])?;
            to_json(ctx.proxy_service().check_proxy(id).await?)
        }
        "check_all_proxies" => to_json(ctx.proxy_service().check_all_proxies().await?),
        "get_proxy_usage" => {
            let id = required_uuid(&args, &["id", "proxy_id"])?;
            to_json(ctx.proxy_service().get_proxy_usage(id)?)
        }

        // --- Profiles / Accounts / Presets / Cookies / Archives / Groups / Tags (29) ---
        "list_profiles" => {
            let filter: Option<ListProfilesFilter> = if args.is_empty() {
                None
            } else if let Some(val) = args.get("filter") {
                if val.is_null() {
                    None
                } else if !val.is_object() {
                    return Err(AppError::new(ErrorCode::ValidationFailed)
                        .with_param("field", "filter")
                        .with_param("reason", "expected_object"));
                } else {
                    Some(deserialize_normalized_value(val.clone(), "filter")?)
                }
            } else {
                Some(deserialize_from_map(&args, "filter")?)
            };
            to_json(ctx.profile_service().list_profiles(filter)?)
        }
        "get_profile_detail" => {
            let id = required_uuid(&args, &["id", "profile_id"])?;
            to_json(ctx.profile_service().get_profile_detail(id)?)
        }
        "create_profile" => {
            let req: CreateProfileRequest = deserialize_single_dto(&args, "req")?;
            to_json(ctx.profile_service().create_profile(req)?)
        }
        "update_profile" => {
            let id = required_uuid(&args, &["id", "profile_id"])?;
            let req: UpdateProfileRequest =
                deserialize_sub_or_rest(&args, "req", &["id", "profile_id"])?;
            to_json(ctx.profile_service().update_profile(id, req)?)
        }
        "clone_profile" => {
            let id = required_uuid(&args, &["id", "profile_id"])?;
            let opts: Option<CloneProfileOptions> =
                deserialize_optional_sub_or_rest(&args, "opts", &["id", "profile_id"])?;
            to_json(ctx.profile_service().clone_profile(id, opts).await?)
        }
        "move_profile_to_trash" => {
            let id = required_uuid(&args, &["id", "profile_id"])?;
            ctx.profile_service().move_profile_to_trash(id).await?;
            Ok(Value::Null)
        }
        "launch_profile" => {
            let id = required_uuid(&args, &["id", "profile_id"])?;
            let opts: Option<LaunchOptions> =
                deserialize_optional_sub_or_rest(&args, "opts", &["id", "profile_id"])?;
            to_json(ctx.profile_service().launch_profile(id, opts).await?)
        }
        "stop_profile" => {
            let id = required_uuid(&args, &["id", "profile_id"])?;
            ctx.profile_service().stop_profile(id).await?;
            Ok(Value::Null)
        }
        "assign_profile_proxy" => {
            let profile_id = required_uuid(&args, &["profile_id", "id"])?;
            let proxy_id = optional_uuid(&args, &["proxy_id"])?;
            to_json(
                ctx.profile_service()
                    .assign_profile_proxy(profile_id, proxy_id)?,
            )
        }
        "get_running_profile_ids" => to_json(ctx.profile_service().get_running_profile_ids().await),
        "shutdown_all_running_profiles" => to_json(
            ctx.profile_service()
                .shutdown_all_running_profiles()
                .await?,
        ),
        "list_profile_accounts" => {
            let profile_id = required_uuid(&args, &["profile_id", "id"])?;
            to_json(ctx.profile_service().list_profile_accounts(profile_id)?)
        }
        "upsert_profile_account" => {
            let req: UpsertProfileAccountRequest = deserialize_single_dto(&args, "req")?;
            to_json(ctx.profile_service().upsert_profile_account(req)?)
        }
        "delete_profile_account" => {
            let account_id = required_uuid(&args, &["account_id", "id"])?;
            ctx.profile_service().delete_profile_account(account_id)?;
            Ok(Value::Null)
        }
        "reveal_account_secret_notes" => {
            let account_id = required_uuid(&args, &["account_id", "id"])?;
            to_json(
                ctx.profile_service()
                    .reveal_account_secret_notes(account_id)?,
            )
        }
        "get_profile_totp_codes" => {
            let profile_ids: Vec<Uuid> =
                optional_typed(&args, &["profile_ids"])?.unwrap_or_default();
            to_json(ctx.profile_service().get_profile_totp_codes(profile_ids)?)
        }
        "parse_otpauth_uri" => {
            let uri = required_string(&args, &["uri"])?;
            to_json(ctx.profile_service().parse_otpauth_uri(uri)?)
        }
        "list_device_presets" => {
            let target_os: Option<TargetOs> = optional_typed(&args, &["target_os"])?;
            to_json(ctx.profile_service().list_device_presets(target_os))
        }
        "preview_fingerprint_preflight" => {
            let profile_id = required_uuid(&args, &["profile_id", "id"])?;
            to_json(
                ctx.profile_service()
                    .preview_fingerprint_preflight(profile_id)?,
            )
        }
        "import_profile_cookies" => {
            let profile_id = required_uuid(&args, &["profile_id", "id"])?;
            let format: CookieFormat = required_typed(&args, &["format"])?;
            let mode: CookieImportMode = required_typed(&args, &["mode"])?;
            let content = required_string(&args, &["content", "payload"])?;
            to_json(
                ctx.profile_service()
                    .import_profile_cookies(profile_id, format, mode, content)
                    .await?,
            )
        }
        "export_profile_cookies" => {
            let profile_id = required_uuid(&args, &["profile_id", "id"])?;
            let format: CookieFormat = required_typed(&args, &["format"])?;
            to_json(
                ctx.profile_service()
                    .export_profile_cookies(profile_id, format)
                    .await?,
            )
        }
        "export_profile_archive" => {
            let profile_id = required_uuid(&args, &["profile_id", "id"])?;
            let dest_path = required_string(&args, &["dest_path", "path"])?;
            let password = optional_string(&args, &["password"])?;
            let opts: Option<ExportProfileArchiveOptions> = deserialize_optional_sub_or_rest(
                &args,
                "opts",
                &["profile_id", "id", "dest_path", "path", "password"],
            )?;
            to_json(
                ctx.profile_service()
                    .export_profile_archive(profile_id, dest_path, password, opts)
                    .await?,
            )
        }
        "import_profile_archive" => {
            let src_path = required_string(&args, &["src_path", "path"])?;
            let password = optional_string(&args, &["password"])?;
            to_json(
                ctx.profile_service()
                    .import_profile_archive(src_path, password)
                    .await?,
            )
        }
        "inspect_storage_usage" => to_json(ctx.profile_service().inspect_storage_usage().await?),
        "inspect_profile_disk_usage" => {
            let profile_id = required_uuid(&args, &["profile_id", "id"])?;
            to_json(
                ctx.profile_service()
                    .inspect_profile_disk_usage(profile_id)
                    .await?,
            )
        }
        "clean_profile_cache" => {
            let profile_id = required_uuid(&args, &["profile_id", "id"])?;
            to_json(
                ctx.profile_service()
                    .clean_profile_cache(profile_id)
                    .await?,
            )
        }
        "list_groups" => to_json(ctx.profile_service().list_groups()?),
        "upsert_group" => {
            let req: UpsertGroupRequest = deserialize_single_dto(&args, "req")?;
            to_json(ctx.profile_service().upsert_group(req)?)
        }
        "delete_group" => {
            let id = required_uuid(&args, &["id", "group_id"])?;
            ctx.profile_service().delete_group(id)?;
            Ok(Value::Null)
        }
        "list_tags" => to_json(ctx.profile_service().list_tags()?),
        "upsert_tag" => {
            let req: UpsertTagRequest = deserialize_single_dto(&args, "req")?;
            to_json(ctx.profile_service().upsert_tag(req)?)
        }
        "delete_tag" => {
            let id = required_uuid(&args, &["id", "tag_id"])?;
            ctx.profile_service().delete_tag(id)?;
            Ok(Value::Null)
        }

        _ => Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "cmd")
            .with_param("reason", "unknown_command")),
    }
}

// ============================================================================
// Top-Level-Only camelCase -> snake_case Adapter & Wrapper Unwrapping
// (NEVER mutates nested `custom_overrides` Camoufox keys!)
// ============================================================================

fn camel_to_snake_key(key: &str) -> String {
    if key.contains('_') || key.contains(':') || key.contains('.') {
        return key.to_string();
    }
    let mut out = String::with_capacity(key.len() + 4);
    for (idx, ch) in key.chars().enumerate() {
        if ch.is_ascii_uppercase() {
            if idx > 0 {
                out.push('_');
            }
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push(ch);
        }
    }
    out
}

fn normalize_top_level_map(map: Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::with_capacity(map.len());
    for (k, v) in map {
        let snake = camel_to_snake_key(&k);
        // Preserve canonical snake_case key if both snake and camel were supplied
        if !out.contains_key(&snake) || snake == k {
            out.insert(snake, v);
        }
    }
    out
}

fn normalize_top_level_object(val: Value) -> AppResult<Map<String, Value>> {
    match val {
        Value::Null => Ok(Map::new()),
        Value::Object(map) => Ok(normalize_top_level_map(map)),
        _ => Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", "args")
            .with_param("reason", "must_be_object")),
    }
}

fn deserialize_normalized_value<T: DeserializeOwned>(val: Value, field: &str) -> AppResult<T> {
    let normalized = match val {
        Value::Object(map) => Value::Object(normalize_top_level_map(map)),
        other => other,
    };
    serde_json::from_value(normalized).map_err(|_| {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", field)
            .with_param("reason", "invalid_args")
    })
}

fn deserialize_from_map<T: DeserializeOwned>(
    map: &Map<String, Value>,
    field: &str,
) -> AppResult<T> {
    serde_json::from_value(Value::Object(map.clone())).map_err(|_| {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", field)
            .with_param("reason", "invalid_args")
    })
}

fn deserialize_single_dto<T: DeserializeOwned>(
    map: &Map<String, Value>,
    wrapper_key: &str,
) -> AppResult<T> {
    if let Some(inner) = map.get(wrapper_key) {
        if !inner.is_object() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", wrapper_key)
                .with_param("reason", "expected_object"));
        }
        return deserialize_normalized_value(inner.clone(), wrapper_key);
    }
    deserialize_from_map(map, wrapper_key)
}

fn deserialize_sub_or_rest<T: DeserializeOwned>(
    map: &Map<String, Value>,
    wrapper_key: &str,
    excluded_keys: &[&str],
) -> AppResult<T> {
    if let Some(inner) = map.get(wrapper_key) {
        if !inner.is_object() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", wrapper_key)
                .with_param("reason", "expected_object"));
        }
        return deserialize_normalized_value(inner.clone(), wrapper_key);
    }
    let mut rest = Map::new();
    for (k, v) in map {
        if !excluded_keys.contains(&k.as_str()) {
            rest.insert(k.clone(), v.clone());
        }
    }
    deserialize_from_map(&rest, wrapper_key)
}

fn deserialize_optional_sub_or_rest<T: DeserializeOwned>(
    map: &Map<String, Value>,
    wrapper_key: &str,
    excluded_keys: &[&str],
) -> AppResult<Option<T>> {
    if let Some(inner) = map.get(wrapper_key) {
        if inner.is_null() {
            return Ok(None);
        }
        if !inner.is_object() {
            return Err(AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", wrapper_key)
                .with_param("reason", "expected_object"));
        }
        return Ok(Some(deserialize_normalized_value(
            inner.clone(),
            wrapper_key,
        )?));
    }
    let mut rest = Map::new();
    for (k, v) in map {
        if !excluded_keys.contains(&k.as_str()) && k != wrapper_key {
            rest.insert(k.clone(), v.clone());
        }
    }
    if rest.is_empty() {
        Ok(None)
    } else {
        Ok(Some(deserialize_from_map(&rest, wrapper_key)?))
    }
}

fn find_key<'a>(map: &'a Map<String, Value>, aliases: &[&str]) -> Option<&'a Value> {
    for key in aliases {
        if let Some(v) = map.get(*key) {
            return Some(v);
        }
    }
    None
}

fn required_string(map: &Map<String, Value>, aliases: &[&str]) -> AppResult<String> {
    let field = aliases.first().copied().unwrap_or("arg");
    find_key(map, aliases)
        .and_then(Value::as_str)
        .map(ToString::to_string)
        .ok_or_else(|| {
            AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", field)
                .with_param("reason", "missing_or_invalid_string")
        })
}

fn optional_string(map: &Map<String, Value>, aliases: &[&str]) -> AppResult<Option<String>> {
    let field = aliases.first().copied().unwrap_or("arg");
    match find_key(map, aliases) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(_) => Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", field)
            .with_param("reason", "expected_string")),
    }
}

fn required_uuid(map: &Map<String, Value>, aliases: &[&str]) -> AppResult<Uuid> {
    let field = aliases.first().copied().unwrap_or("id");
    let raw = required_string(map, aliases)?;
    Uuid::parse_str(raw.trim()).map_err(|_| {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", field)
            .with_param("reason", "invalid_uuid")
    })
}

fn optional_uuid(map: &Map<String, Value>, aliases: &[&str]) -> AppResult<Option<Uuid>> {
    let field = aliases.first().copied().unwrap_or("id");
    match optional_string(map, aliases)? {
        None => Ok(None),
        Some(s) if s.trim().is_empty() => Ok(None),
        Some(s) => Uuid::parse_str(s.trim()).map(Some).map_err(|_| {
            AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", field)
                .with_param("reason", "invalid_uuid")
        }),
    }
}

fn required_bool(map: &Map<String, Value>, aliases: &[&str]) -> AppResult<bool> {
    let field = aliases.first().copied().unwrap_or("flag");
    find_key(map, aliases)
        .and_then(Value::as_bool)
        .ok_or_else(|| {
            AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", field)
                .with_param("reason", "expected_bool")
        })
}

fn optional_bool(map: &Map<String, Value>, aliases: &[&str]) -> AppResult<Option<bool>> {
    let field = aliases.first().copied().unwrap_or("flag");
    match find_key(map, aliases) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", field)
            .with_param("reason", "expected_bool")),
    }
}

fn optional_u32(map: &Map<String, Value>, aliases: &[&str]) -> AppResult<Option<u32>> {
    let field = aliases.first().copied().unwrap_or("number");
    match find_key(map, aliases) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .map(Some)
            .ok_or_else(|| {
                AppError::new(ErrorCode::ValidationFailed)
                    .with_param("field", field)
                    .with_param("reason", "expected_u32")
            }),
    }
}

fn optional_u64(map: &Map<String, Value>, aliases: &[&str]) -> AppResult<Option<u64>> {
    let field = aliases.first().copied().unwrap_or("number");
    match find_key(map, aliases) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v.as_u64().map(Some).ok_or_else(|| {
            AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", field)
                .with_param("reason", "expected_u64")
        }),
    }
}

fn required_typed<T: DeserializeOwned>(map: &Map<String, Value>, aliases: &[&str]) -> AppResult<T> {
    let field = aliases.first().copied().unwrap_or("arg");
    let val = find_key(map, aliases).ok_or_else(|| {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", field)
            .with_param("reason", "missing_field")
    })?;
    serde_json::from_value(val.clone()).map_err(|_| {
        AppError::new(ErrorCode::ValidationFailed)
            .with_param("field", field)
            .with_param("reason", "invalid_value")
    })
}

fn optional_typed<T: DeserializeOwned>(
    map: &Map<String, Value>,
    aliases: &[&str],
) -> AppResult<Option<T>> {
    let field = aliases.first().copied().unwrap_or("arg");
    match find_key(map, aliases) {
        None | Some(Value::Null) => Ok(None),
        Some(val) => serde_json::from_value(val.clone()).map(Some).map_err(|_| {
            AppError::new(ErrorCode::ValidationFailed)
                .with_param("field", field)
                .with_param("reason", "invalid_value")
        }),
    }
}

fn to_json<T: serde::Serialize>(val: T) -> AppResult<Value> {
    serde_json::to_value(val).map_err(|_| {
        AppError::new(ErrorCode::InternalError).with_param("detail", "serialize_command_output")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn camel_to_snake_preserves_camoufox_custom_override_keys() {
        let input = json!({
            "req": {
                "name": "Alpha",
                "uboEnabled": false,
                "customOverrides": {
                    "webGl:renderer": "NVIDIA RTX 4060",
                    "navigator.userAgent": "Mozilla/5.0",
                    "AudioContext:sampleRate": 48000
                }
            }
        });
        let map = normalize_top_level_object(input).expect("norm");
        let parsed: CreateProfileRequest = deserialize_single_dto(&map, "req").expect("dto");
        assert_eq!(parsed.name, "Alpha");
        assert!(!parsed.ubo_enabled);
        let overrides = parsed.custom_overrides.expect("overrides");
        assert_eq!(overrides["webGl:renderer"], "NVIDIA RTX 4060");
        assert_eq!(overrides["navigator.userAgent"], "Mozilla/5.0");
        assert_eq!(overrides["AudioContext:sampleRate"], 48000);
    }

    #[test]
    fn parse_cli_args_supports_both_flag_styles() {
        let p = parse_cli_args(vec![
            "--data-dir=/tmp/a".to_string(),
            "--exe-dir".to_string(),
            "/tmp/b".to_string(),
            "exec".to_string(),
            "get_app_bootstrap".to_string(),
            "--input={}".to_string(),
        ])
        .expect("parse");
        assert_eq!(p.data_dir, Some(PathBuf::from("/tmp/a")));
        assert_eq!(p.exe_dir, Some(PathBuf::from("/tmp/b")));
        assert!(matches!(p.mode, CliMode::Exec { command, .. } if command == "get_app_bootstrap"));
    }

    #[test]
    fn parse_cli_args_supports_help_flags() {
        for flag in ["--help", "-h"] {
            let p = parse_cli_args(vec![flag.to_string()]).expect("help flag parses");
            assert!(matches!(p.mode, CliMode::Help));
            assert!(p.data_dir.is_none());
            assert!(p.exe_dir.is_none());
        }

        let with_dir = parse_cli_args(vec![
            "--data-dir".to_string(),
            "/tmp/cfm-help".to_string(),
            "--help".to_string(),
        ])
        .expect("help after flags parses");
        assert_eq!(with_dir.data_dir, Some(PathBuf::from("/tmp/cfm-help")));
        assert!(matches!(with_dir.mode, CliMode::Help));

        let subcmd_help = parse_cli_args(vec!["exec".to_string(), "-h".to_string()])
            .expect("subcommand help parses");
        assert!(matches!(subcmd_help.mode, CliMode::Help));

        // `--help` inside an `--input` payload value must not trigger CliMode::Help.
        let input_with_help = parse_cli_args(vec![
            "exec".to_string(),
            "get_app_bootstrap".to_string(),
            "--input".to_string(),
            "{\"note\":\"--help\"}".to_string(),
        ])
        .expect("input payload parses as exec");
        assert!(
            matches!(input_with_help.mode, CliMode::Exec { command, .. } if command == "get_app_bootstrap")
        );
    }

    #[test]
    fn rejects_malformed_non_object_wrapper_payloads_with_validation_failed() {
        // 1. update_settings: {"patch": 123}
        let patch_map = normalize_top_level_object(json!({ "patch": 123 })).expect("norm");
        let patch_err =
            deserialize_single_dto::<UpdateSettingsPatch>(&patch_map, "patch").unwrap_err();
        assert_eq!(patch_err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            patch_err.params.get("field").map(String::as_str),
            Some("patch")
        );
        assert_eq!(
            patch_err.params.get("reason").map(String::as_str),
            Some("expected_object")
        );

        // 2. update_profile: {"id": "...", "req": ["bad"]}
        let req_map = normalize_top_level_object(json!({ "id": Uuid::new_v4(), "req": ["bad"] }))
            .expect("norm");
        let req_err =
            deserialize_sub_or_rest::<UpdateProfileRequest>(&req_map, "req", &["id", "profile_id"])
                .unwrap_err();
        assert_eq!(req_err.code, ErrorCode::ValidationFailed);
        assert_eq!(req_err.params.get("field").map(String::as_str), Some("req"));
        assert_eq!(
            req_err.params.get("reason").map(String::as_str),
            Some("expected_object")
        );

        // 3. clone_profile: {"id": "...", "opts": "not_an_object"}
        let clone_map = normalize_top_level_object(json!({
            "id": Uuid::new_v4(),
            "opts": "not_an_object"
        }))
        .expect("norm");
        let clone_err = deserialize_optional_sub_or_rest::<CloneProfileOptions>(
            &clone_map,
            "opts",
            &["id", "profile_id"],
        )
        .unwrap_err();
        assert_eq!(clone_err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            clone_err.params.get("field").map(String::as_str),
            Some("opts")
        );
        assert_eq!(
            clone_err.params.get("reason").map(String::as_str),
            Some("expected_object")
        );

        // 4. launch_profile: {"id": "...", "opts": 999}
        let launch_map = normalize_top_level_object(json!({
            "id": Uuid::new_v4(),
            "opts": 999
        }))
        .expect("norm");
        let launch_err = deserialize_optional_sub_or_rest::<LaunchOptions>(
            &launch_map,
            "opts",
            &["id", "profile_id"],
        )
        .unwrap_err();
        assert_eq!(launch_err.code, ErrorCode::ValidationFailed);
        assert_eq!(
            launch_err.params.get("field").map(String::as_str),
            Some("opts")
        );
        assert_eq!(
            launch_err.params.get("reason").map(String::as_str),
            Some("expected_object")
        );

        // 5. Explicit null on optional wrapper still succeeds as None
        let null_opts = normalize_top_level_object(json!({ "id": Uuid::new_v4(), "opts": null }))
            .expect("norm");
        let parsed_null = deserialize_optional_sub_or_rest::<LaunchOptions>(
            &null_opts,
            "opts",
            &["id", "profile_id"],
        )
        .expect("null opts");
        assert!(parsed_null.is_none());
    }
}
