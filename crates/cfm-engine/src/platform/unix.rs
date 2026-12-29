//! Unix process-group supervision (`F030`): `process_group(0)` + `kill(-pgid, SIGTERM -> SIGKILL)`.

use std::io;
use std::time::Duration;

use super::ScreenWorkArea;

pub(super) fn primary_monitor_logical_work_area() -> Option<ScreenWorkArea> {
    // Headless / CLI Unix callers have no window server dependency; Tauri GUI passes the
    // monitor work area explicitly via `LaunchProfileRequest::host_work_area`.
    None
}

pub(super) fn primary_monitor_scale_factor() -> Option<f64> {
    // Tauri GUI passes `monitor.scale_factor()` explicitly on macOS/Linux desktop launches.
    None
}

pub(super) fn configure_command_for_process_tree(cmd: &mut tokio::process::Command) {
    // Places the spawned browser in its own process group (`pgid == pid`) without unsafe `pre_exec`.
    cmd.process_group(0);
}

pub(super) struct InnerHandle {
    pgid: Option<libc::pid_t>,
}

impl InnerHandle {
    pub(super) fn attach(child: &tokio::process::Child) -> io::Result<Self> {
        let pgid = child
            .id()
            .and_then(|id| libc::pid_t::try_from(id).ok())
            .filter(|&p| p > 0);
        Ok(Self { pgid })
    }

    pub(super) fn detached() -> Self {
        Self { pgid: None }
    }

    pub(super) fn set_kill_on_close(&self, _enabled: bool) -> io::Result<()> {
        Ok(())
    }

    pub(super) async fn terminate_gracefully(
        &self,
        child: &mut tokio::process::Child,
        grace_period: Duration,
    ) -> io::Result<()> {
        if child.try_wait()?.is_some() {
            // Leader already exited; still sweep `-pgid` so orphaned helper/renderer
            // subchildren cannot survive.
            if let Some(pgid) = self.pgid.filter(|&p| p > 0) {
                let neg_pgid = -pgid;
                if process_group_has_survivors(neg_pgid) {
                    let _ = send_signal_ignore_esrch(neg_pgid, libc::SIGTERM);
                    let sweep_grace = grace_period.min(Duration::from_millis(250));
                    let deadline = tokio::time::Instant::now() + sweep_grace;
                    while process_group_has_survivors(neg_pgid)
                        && tokio::time::Instant::now() < deadline
                    {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                    if process_group_has_survivors(neg_pgid) {
                        let _ = send_signal_ignore_esrch(neg_pgid, libc::SIGKILL);
                    }
                }
            }
            return Ok(());
        }

        if let Some(pgid) = self.pgid.filter(|&p| p > 1) {
            let neg_pgid = -pgid;
            // Signal ONLY the browser leader PID first so multi-process browsers (Chromium's
            // Network Service / SQLitePersistentCookieStore, Firefox storage workers) receive
            // an orderly shutdown from the browser process and flush cookies/IndexedDB cleanly
            // instead of dying simultaneously with the leader.
            send_signal_to_pid_ignore_esrch(pgid, libc::SIGTERM)?;

            match tokio::time::timeout(grace_period, child.wait()).await {
                Ok(Ok(_status)) => {
                    // Leader exited gracefully; sweep any orphaned helpers still in `-pgid`.
                    if process_group_has_survivors(neg_pgid) {
                        let _ = send_signal_ignore_esrch(neg_pgid, libc::SIGTERM);
                        let sweep_deadline = tokio::time::Instant::now()
                            + grace_period.min(Duration::from_millis(250));
                        while process_group_has_survivors(neg_pgid)
                            && tokio::time::Instant::now() < sweep_deadline
                        {
                            tokio::time::sleep(Duration::from_millis(25)).await;
                        }
                        if process_group_has_survivors(neg_pgid) {
                            let _ = send_signal_ignore_esrch(neg_pgid, libc::SIGKILL);
                        }
                    }
                    return Ok(());
                }
                Ok(Err(err)) => {
                    let _ = send_signal_ignore_esrch(neg_pgid, libc::SIGKILL);
                    let _ = child.kill().await;
                    return Err(err);
                }
                Err(_elapsed) => {
                    let _ = send_signal_ignore_esrch(neg_pgid, libc::SIGKILL);
                    let _ = child.kill().await;
                    let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
                    return Ok(());
                }
            }
        }

        let _ = child.kill().await;
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
        Ok(())
    }

    pub(super) async fn request_chromium_graceful_exit(
        &self,
        child: &mut tokio::process::Child,
        grace_period: Duration,
    ) -> bool {
        if child.try_wait().ok().flatten().is_some() {
            return true;
        }
        let Some(leader_pid) = self.pgid.filter(|&p| p > 1) else {
            return false;
        };
        if send_signal_to_pid_ignore_esrch(leader_pid, libc::SIGINT).is_err() {
            return false;
        }
        matches!(
            tokio::time::timeout(grace_period, child.wait()).await,
            Ok(Ok(_))
        )
    }
}

fn send_signal_to_pid_ignore_esrch(pid: libc::pid_t, signal: libc::c_int) -> io::Result<()> {
    // Strictly guard `pid > 1` so we NEVER signal PID 0, -1, or init (1).
    if pid <= 1 {
        return Ok(());
    }
    // SAFETY: `pid > 1` targets the spawned child leader process and `signal` is a valid POSIX signal.
    let rc = unsafe { libc::kill(pid, signal) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) {
        Ok(())
    } else {
        Err(err)
    }
}

fn send_signal_ignore_esrch(neg_pgid: libc::pid_t, signal: libc::c_int) -> io::Result<()> {
    // Strictly guard `neg_pgid < -1` so we NEVER signal PID 0, -1, or init (1).
    if neg_pgid >= -1 {
        return Ok(());
    }
    // SAFETY: `neg_pgid < -1` strictly targets the isolated child process group created via
    // `process_group(0)` and `signal` is a valid POSIX signal constant (`SIGTERM`/`SIGKILL`).
    let rc = unsafe { libc::kill(neg_pgid, signal) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::ESRCH) {
        Ok(())
    } else {
        Err(err)
    }
}

fn process_group_has_survivors(neg_pgid: libc::pid_t) -> bool {
    if neg_pgid >= -1 {
        return false;
    }
    // SAFETY: `kill(neg_pgid, 0)` performs a non-destructive existence probe on the isolated
    // process group (`neg_pgid < -1`).
    let rc = unsafe { libc::kill(neg_pgid, 0) };
    if rc == 0 {
        true
    } else {
        let err = io::Error::last_os_error();
        err.raw_os_error() == Some(libc::EPERM)
    }
}
