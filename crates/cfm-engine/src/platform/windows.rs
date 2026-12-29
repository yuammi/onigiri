//! Windows Job Object process-tree supervision (`F030`) and DPI-aware monitor metrics
//! via `windows-sys 0.101`:
//! - `KILL_ON_JOB_CLOSE` is OFF by default so "Keep browsers running on Manager exit" works cleanly.
//! - `ERROR_ACCESS_DENIED` on `AssignProcessToJobObject` degrades gracefully instead of blocking launch.
//! - `terminate_gracefully` posts `WM_CLOSE` to visible unowned top-level windows in the Job Object
//!   (or child process tree when Job attachment degraded) so Camoufox/Firefox can cleanly flush
//!   `xulstore.json`, `cookies.sqlite`, `sessionCheckpoints.json`, and startup cache before exiting;
//!   escalates to `TerminateJobObject` ONLY after `grace_period` elapses or if orphaned helper
//!   subprocesses remain after clean exit drain.
//! - Explicitly NEVER sets `CREATE_NO_WINDOW` (Camoufox is a GUI browser).

use std::collections::HashSet;
use std::ffi::c_void;
use std::io;
use std::mem::{size_of, zeroed};
use std::ptr;
use std::time::Duration;

use ::windows::Win32::{
    Foundation::{HWND as ShellWindow, RPC_E_CHANGED_MODE},
    Storage::EnhancedStorage::PKEY_AppUserModel_ID,
    System::{
        Com::{
            CoInitializeEx, CoUninitialize,
            StructuredStorage::{PropVariantChangeType, PROPVARIANT, PVCHF_DEFAULT},
            COINIT_MULTITHREADED,
        },
        Variant::VT_LPWSTR,
    },
    UI::Shell::PropertiesSystem::{IPropertyStore, SHGetPropertyStoreForWindow},
};
use cfm_domain::models::EngineKind;
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_MORE_DATA, HANDLE, HWND, LPARAM, POINT,
    TRUE,
};
use windows_sys::Win32::Graphics::Gdi::{
    GetMonitorInfoW, MonitorFromPoint, MONITORINFO, MONITOR_DEFAULTTOPRIMARY,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicProcessIdList,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject, JOBOBJECT_BASIC_PROCESS_ID_LIST, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows_sys::Win32::UI::HiDpi::{GetDpiForMonitor, GetDpiForWindow, MDT_EFFECTIVE_DPI};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateIconFromResourceEx, EnumWindows, GetClassNameW, GetWindow, GetWindowLongW,
    GetWindowThreadProcessId, IsWindowVisible, PostMessageW, SendMessageTimeoutW, GWL_EXSTYLE,
    GW_OWNER, ICON_BIG, ICON_SMALL, SMTO_ABORTIFHUNG, SMTO_ERRORONEXIT, WM_CLOSE, WM_GETICON,
    WM_SETICON, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW,
};

use super::ScreenWorkArea;

const STANDARD_WINDOWS_DPI: u32 = 96;
const MIN_PLAUSIBLE_DPI: u32 = 48;
const MAX_PLAUSIBLE_DPI: u32 = 960;
const INITIAL_JOB_PID_CAPACITY: usize = 64;
const MAX_JOB_PID_CAPACITY: usize = 4_096;
const GRACEFUL_POLL_INTERVAL: Duration = Duration::from_millis(50);
const SURVIVOR_DRAIN_CAP: Duration = Duration::from_millis(500);
const LEADER_EXITED_DRAIN_CAP: Duration = Duration::from_millis(250);
const SURVIVOR_POLL_INTERVAL: Duration = Duration::from_millis(25);

pub(super) fn primary_monitor_logical_work_area() -> Option<ScreenWorkArea> {
    // SAFETY: `MonitorFromPoint` with `MONITOR_DEFAULTTOPRIMARY` returns the primary monitor
    // handle or null if no monitor is attached.
    let hmon = unsafe { MonitorFromPoint(POINT { x: 0, y: 0 }, MONITOR_DEFAULTTOPRIMARY) };
    if hmon.is_null() {
        return None;
    }

    // SAFETY: `MONITORINFO` is a plain C repr struct with `cbSize` set to its exact byte size.
    let mut info: MONITORINFO = unsafe { zeroed() };
    info.cbSize = size_of::<MONITORINFO>() as u32;
    let ok = unsafe { GetMonitorInfoW(hmon, &mut info) };
    if ok == 0 {
        return None;
    }

    let raw_w = info.rcWork.right.saturating_sub(info.rcWork.left);
    let raw_h = info.rcWork.bottom.saturating_sub(info.rcWork.top);

    // Note: Under Windows Per-Monitor V2 (`onigiri.exe`), `rcWork` is physical pixels
    // and `GetDpiForMonitor` returns the monitor's effective DPI (e.g. 192 for 200% scaling).
    // Under DPI-unaware processes (`cfm-cli.exe`), Windows virtualizes `rcWork` to 96-DPI
    // logical coordinates and `GetDpiForMonitor` returns 96. In all awareness modes,
    // `raw * 96 / dpi` yields the exact logical DIP working area.
    let mut dpi_x: u32 = STANDARD_WINDOWS_DPI;
    let mut dpi_y: u32 = STANDARD_WINDOWS_DPI;
    // SAFETY: `hmon` is a valid monitor handle and `dpi_x`/`dpi_y` are valid writable out-params.
    let hr = unsafe { GetDpiForMonitor(hmon, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y) };
    if hr != 0 {
        dpi_x = STANDARD_WINDOWS_DPI;
        dpi_y = STANDARD_WINDOWS_DPI;
    }

    scale_work_area_to_logical(raw_w, raw_h, dpi_x, dpi_y)
}

pub(super) fn primary_monitor_scale_factor() -> Option<f64> {
    // SAFETY: `MonitorFromPoint` with `MONITOR_DEFAULTTOPRIMARY` returns the primary monitor
    // handle or null if no monitor is attached.
    let hmon = unsafe { MonitorFromPoint(POINT { x: 0, y: 0 }, MONITOR_DEFAULTTOPRIMARY) };
    if hmon.is_null() {
        return None;
    }

    let mut dpi_x: u32 = STANDARD_WINDOWS_DPI;
    let mut dpi_y: u32 = STANDARD_WINDOWS_DPI;
    // SAFETY: `hmon` is a valid monitor handle and `dpi_x`/`dpi_y` are valid writable out-params.
    let hr = unsafe { GetDpiForMonitor(hmon, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y) };
    if hr != 0 {
        return None;
    }
    scale_factor_from_dpi(dpi_x)
}

fn scale_factor_from_dpi(dpi_x: u32) -> Option<f64> {
    if !(MIN_PLAUSIBLE_DPI..=MAX_PLAUSIBLE_DPI).contains(&dpi_x) {
        return None;
    }
    let raw = (dpi_x as f64) / (STANDARD_WINDOWS_DPI as f64);
    if !raw.is_finite() || raw <= 0.0 {
        return None;
    }
    Some(raw.clamp(1.0, 4.0))
}

fn scale_work_area_to_logical(
    raw_w: i32,
    raw_h: i32,
    dpi_x: u32,
    dpi_y: u32,
) -> Option<ScreenWorkArea> {
    if raw_w <= 0 || raw_h <= 0 {
        return None;
    }
    let eff_dx = if (MIN_PLAUSIBLE_DPI..=MAX_PLAUSIBLE_DPI).contains(&dpi_x) {
        dpi_x
    } else {
        STANDARD_WINDOWS_DPI
    };
    let eff_dy = if (MIN_PLAUSIBLE_DPI..=MAX_PLAUSIBLE_DPI).contains(&dpi_y) {
        dpi_y
    } else {
        STANDARD_WINDOWS_DPI
    };

    let width = ((raw_w as f64) * (STANDARD_WINDOWS_DPI as f64) / (eff_dx as f64)).round();
    let height = ((raw_h as f64) * (STANDARD_WINDOWS_DPI as f64) / (eff_dy as f64)).round();
    if !width.is_finite() || !height.is_finite() || width < 1.0 || height < 1.0 {
        return None;
    }
    Some(ScreenWorkArea {
        width: width.min(u32::MAX as f64) as u32,
        height: height.min(u32::MAX as f64) as u32,
    })
}

pub(super) fn configure_command_for_process_tree(_cmd: &mut tokio::process::Command) {
    // Intentionally empty: NEVER set `CREATE_NO_WINDOW` on a GUI Camoufox browser process.
}

struct RawJobHandle(HANDLE);

// SAFETY: Win32 Job Object handles are kernel handles that can safely be passed and closed
// across threads; all operations on `HANDLE` are thread-safe in the Windows kernel.
unsafe impl Send for RawJobHandle {}
unsafe impl Sync for RawJobHandle {}

impl Drop for RawJobHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an owned valid Job Object handle created by `CreateJobObjectW`
            // and is closed exactly once on `Drop`. Because `KILL_ON_JOB_CLOSE` defaults to OFF,
            // closing the handle leaves detached browsers alive when requested.
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

pub(super) struct InnerHandle {
    job: Option<RawJobHandle>,
}

impl InnerHandle {
    pub(super) fn attach(child: &tokio::process::Child) -> io::Result<Self> {
        let Some(raw_proc) = child.raw_handle() else {
            return Ok(Self { job: None });
        };

        // SAFETY: Passing null security attributes and null name creates an anonymous Job Object
        // owned by the current process. Returned handle is checked for null immediately.
        let hjob = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if hjob.is_null() {
            // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
            let code = unsafe { GetLastError() };
            tracing::warn!(
                win32_error = code,
                "CreateJobObjectW failed; continuing without Job Object tree supervision"
            );
            return Ok(Self { job: None });
        }

        let job = RawJobHandle(hjob);

        // SAFETY: `job.0` is a valid Job Object handle and `raw_proc` is the live process handle
        // borrowed from `child` for the duration of this synchronous FFI call.
        let assigned = unsafe { AssignProcessToJobObject(job.0, raw_proc) };
        if assigned == 0 {
            // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
            let code = unsafe { GetLastError() };
            if code == ERROR_ACCESS_DENIED {
                tracing::warn!(
                    win32_error = code,
                    "AssignProcessToJobObject returned ERROR_ACCESS_DENIED; degrading gracefully"
                );
            } else {
                tracing::warn!(
                    win32_error = code,
                    "AssignProcessToJobObject failed; degrading gracefully"
                );
            }
            drop(job);
            return Ok(Self { job: None });
        }

        Ok(Self { job: Some(job) })
    }

    pub(super) fn detached() -> Self {
        Self { job: None }
    }

    pub(super) fn set_kill_on_close(&self, enabled: bool) -> io::Result<()> {
        let Some(ref job) = self.job else {
            return Ok(());
        };

        // SAFETY: `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` is a plain C repr struct where all-zero
        // is a valid initial state.
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
        info.BasicLimitInformation.LimitFlags = if enabled {
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        } else {
            0
        };

        // SAFETY: `job.0` is a valid owned Job Object handle and `info` lives for the full call
        // with exact byte size `size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()`.
        let ok = unsafe {
            SetInformationJobObject(
                job.0,
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast::<c_void>(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub(super) async fn request_chromium_graceful_exit(
        &self,
        child: &mut tokio::process::Child,
        _grace_period: Duration,
    ) -> bool {
        // On Windows, `terminate_gracefully` already posts `WM_CLOSE` to top-level Chromium
        // windows, triggering clean SQLite/DPAPI cookie flush before Job Object termination.
        child.try_wait().ok().flatten().is_some()
    }

    pub(super) async fn terminate_gracefully(
        &self,
        child: &mut tokio::process::Child,
        grace_period: Duration,
    ) -> io::Result<()> {
        if child.try_wait()?.is_some() {
            // Leader already exited. If all Job Object subprocesses are already gone, return
            // immediately without invoking `TerminateJobObject`. If helper subprocesses are still
            // wrapping up shutdown, wait briefly before hard-sweeping orphans (`L-004`).
            if let Some(ref job) = self.job {
                let drain = grace_period.min(LEADER_EXITED_DRAIN_CAP);
                let mut signaled = HashSet::new();
                let initial_pids = query_job_process_ids(job.0);
                if initial_pids.is_empty() {
                    return Ok(());
                }
                if !drain.is_zero() {
                    let pid_set: HashSet<u32> = initial_pids.into_iter().collect();
                    let _ = post_wm_close_to_pids(&pid_set, &mut signaled);
                    drain_job_or_terminate(job, drain).await;
                } else {
                    terminate_job_hard(job.0);
                }
            }
            return Ok(());
        }

        // Leader is still running: send asynchronous `WM_CLOSE` to visible unowned top-level
        // browser windows in the process tree and wait up to `grace_period` so Camoufox/Firefox
        // flushes `xulstore.json`, `cookies.sqlite`, `sessionCheckpoints.json`, and startup cache.
        let mut signaled_hwnds: HashSet<usize> = HashSet::new();
        if !grace_period.is_zero() {
            let deadline = tokio::time::Instant::now() + grace_period;
            loop {
                let pids = self.collect_target_pids(child.id());
                if !pids.is_empty() {
                    let _ = post_wm_close_to_pids(&pids, &mut signaled_hwnds);
                }

                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }

                let tick = remaining.min(GRACEFUL_POLL_INTERVAL);
                match tokio::time::timeout(tick, child.wait()).await {
                    Ok(Ok(_status)) => {
                        // Leader exited cleanly inside the grace period. Give any helper/GPU
                        // child subprocesses a brief drain window before forcing cleanup.
                        if let Some(ref job) = self.job {
                            let rem =
                                deadline.saturating_duration_since(tokio::time::Instant::now());
                            drain_job_or_terminate(job, rem.min(SURVIVOR_DRAIN_CAP)).await;
                        }
                        return Ok(());
                    }
                    Ok(Err(err)) => {
                        self.force_terminate(child).await;
                        return Err(err);
                    }
                    Err(_tick_elapsed) => {
                        // Continue polling so windows that finish mapping mid-stop (e.g. clicking
                        // Stop shortly after Launch, or secondary windows) also receive `WM_CLOSE`.
                    }
                }
            }

            tracing::warn!(
                grace_ms = grace_period.as_millis() as u64,
                signaled_windows = signaled_hwnds.len(),
                "browser process did not exit within Windows graceful close window; escalating to forced termination"
            );
        }

        self.force_terminate(child).await;
        Ok(())
    }

    fn collect_target_pids(&self, leader_pid: Option<u32>) -> HashSet<u32> {
        if let Some(ref job) = self.job {
            let mut pids: HashSet<u32> = query_job_process_ids(job.0).into_iter().collect();
            if let Some(pid) = leader_pid.filter(|&p| p > 0) {
                pids.insert(pid);
            }
            return pids;
        }

        // Fallback when Job Object attachment degraded (`ERROR_ACCESS_DENIED`): include the
        // launcher PID plus all live descendants so `-wait-for-browser` child windows still
        // receive `WM_CLOSE`.
        let Some(root_pid) = leader_pid.filter(|&p| p > 0) else {
            return HashSet::new();
        };
        collect_descendant_pids(root_pid)
    }

    async fn force_terminate(&self, child: &mut tokio::process::Child) {
        if let Some(ref job) = self.job {
            // SAFETY: `job.0` is a valid owned Job Object handle (zero PID-reuse risk).
            let ok = unsafe { TerminateJobObject(job.0, 1) };
            if ok == 0 {
                let _ = child.kill().await;
            }
        } else {
            let _ = child.kill().await;
        }
        let _ = tokio::time::timeout(Duration::from_secs(2), child.wait()).await;
    }
}

fn terminate_job_hard(job: HANDLE) {
    // SAFETY: `job` is a valid owned Job Object handle.
    let _ = unsafe { TerminateJobObject(job, 1) };
}

async fn drain_job_or_terminate(job: &RawJobHandle, drain_budget: Duration) {
    if query_job_process_ids(job.0).is_empty() {
        return;
    }
    let deadline = tokio::time::Instant::now() + drain_budget;
    while tokio::time::Instant::now() < deadline {
        if query_job_process_ids(job.0).is_empty() {
            return;
        }
        tokio::time::sleep(SURVIVOR_POLL_INTERVAL).await;
    }
    if !query_job_process_ids(job.0).is_empty() {
        terminate_job_hard(job.0);
    }
}

fn query_job_process_ids(job: HANDLE) -> Vec<u32> {
    let mut cap = INITIAL_JOB_PID_CAPACITY;
    loop {
        let header_size = size_of::<JOBOBJECT_BASIC_PROCESS_ID_LIST>();
        let extra_entries = cap.saturating_sub(1);
        let total_bytes = header_size.saturating_add(extra_entries * size_of::<usize>());
        let word_len = total_bytes.div_ceil(size_of::<usize>());
        let mut buf: Vec<usize> = vec![0; word_len];
        let buf_bytes = (buf.len() * size_of::<usize>()) as u32;

        // SAFETY: `buf` is `usize`-aligned (meeting `JOBOBJECT_BASIC_PROCESS_ID_LIST` alignment)
        // and spans `buf_bytes` writable bytes. `job` is a valid owned Job Object handle.
        let ok = unsafe {
            QueryInformationJobObject(
                job,
                JobObjectBasicProcessIdList,
                buf.as_mut_ptr().cast::<c_void>(),
                buf_bytes,
                ptr::null_mut(),
            )
        };

        if ok != 0 {
            // SAFETY: On success `QueryInformationJobObject` initialized the header and
            // `NumberOfProcessIdsInList` trailing `usize` process IDs inside `buf`.
            let header = unsafe { &*buf.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>() };
            let count = (header.NumberOfProcessIdsInList as usize).min(cap);
            let list_ptr = ptr::addr_of!(header.ProcessIdList).cast::<usize>();
            let mut out = Vec::with_capacity(count);
            for idx in 0..count {
                // SAFETY: `idx < count <= cap` is strictly within `buf`.
                let raw_pid = unsafe { ptr::read_unaligned(list_ptr.add(idx)) };
                if let Ok(pid) = u32::try_from(raw_pid) {
                    if pid > 0 {
                        out.push(pid);
                    }
                }
            }
            return out;
        }

        // SAFETY: `GetLastError` reads the calling thread's last Win32 error code.
        let err = unsafe { GetLastError() };
        if err == ERROR_MORE_DATA && cap < MAX_JOB_PID_CAPACITY {
            // SAFETY: On `ERROR_MORE_DATA`, Windows writes `NumberOfAssignedProcesses` in header.
            let header = unsafe { &*buf.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>() };
            let needed = (header.NumberOfAssignedProcesses as usize).max(cap.saturating_mul(2));
            cap = needed.min(MAX_JOB_PID_CAPACITY);
            continue;
        }
        return Vec::new();
    }
}

fn collect_descendant_pids(root_pid: u32) -> HashSet<u32> {
    let mut set = HashSet::new();
    set.insert(root_pid);

    let Ok(mut sys) = System::new() else {
        return set;
    };
    sys.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());
    let mut changed = true;
    while changed {
        changed = false;
        for (pid, proc_) in sys.processes() {
            let pid_u32 = pid.as_u32();
            if set.contains(&pid_u32) {
                continue;
            }
            if let Some(parent) = proc_.parent() {
                if set.contains(&parent.as_u32()) && parent != Pid::from_u32(0) {
                    set.insert(pid_u32);
                    changed = true;
                }
            }
        }
    }
    set
}

struct EnumWindowsCtx<'a> {
    target_pids: &'a HashSet<u32>,
    primary: Vec<HWND>,
    tool_fallback: Vec<HWND>,
}

unsafe extern "system" fn collect_process_windows_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    if lparam == 0 {
        return TRUE;
    }
    // SAFETY: `lparam` points to the stack-local `EnumWindowsCtx` created inside
    // `process_windows` for the synchronous duration of `EnumWindows`.
    let ctx = unsafe { &mut *(lparam as *mut EnumWindowsCtx<'_>) };

    let mut window_pid: u32 = 0;
    // SAFETY: `hwnd` is supplied by `EnumWindows`; `window_pid` is a valid out-pointer.
    unsafe {
        GetWindowThreadProcessId(hwnd, &mut window_pid);
    }
    if window_pid == 0 || !ctx.target_pids.contains(&window_pid) {
        return TRUE;
    }

    // Ignore hidden/message-only helper windows (`MozillaHiddenWindowClass`, IME, etc.).
    // Minimized windows and windows on other virtual desktops retain `WS_VISIBLE`, so
    // `IsWindowVisible` stays non-zero for them.
    // SAFETY: `hwnd` is a valid top-level window handle passed by `EnumWindows`.
    if unsafe { IsWindowVisible(hwnd) } == 0 {
        return TRUE;
    }
    // Only skip popups/alerts owned by another *visible* window so top-level windows whose
    // owner is null or an invisible hidden/parking window (e.g. `MozillaHiddenWindowClass`)
    // still receive `WM_CLOSE`.
    let owner = unsafe { GetWindow(hwnd, GW_OWNER) };
    if !owner.is_null() && unsafe { IsWindowVisible(owner) } != 0 {
        return TRUE;
    }

    let ex_style = unsafe { GetWindowLongW(hwnd, GWL_EXSTYLE) } as u32;
    // Ignore non-activating Windows shell/IME overlay windows injected into GUI processes
    // (e.g. `UAC_InputIndicatorOverlayWnd` / `UAC Input Indicator`) so `WM_CLOSE` targets
    // genuine browser/application windows rather than OS input indicators.
    if (ex_style & WS_EX_NOACTIVATE) != 0 {
        return TRUE;
    }
    if (ex_style & WS_EX_TOOLWINDOW) == 0 {
        ctx.primary.push(hwnd);
    } else {
        ctx.tool_fallback.push(hwnd);
    }
    TRUE
}

fn process_windows(target_pids: &HashSet<u32>) -> EnumWindowsCtx<'_> {
    let mut ctx = EnumWindowsCtx {
        target_pids,
        primary: Vec::new(),
        tool_fallback: Vec::new(),
    };
    // SAFETY: `EnumWindows` executes synchronously on the current thread and does not retain
    // `lparam` after returning.
    unsafe {
        EnumWindows(
            Some(collect_process_windows_proc),
            (&mut ctx as *mut EnumWindowsCtx<'_>) as LPARAM,
        );
    }

    ctx
}

/// Keep a small, process-wide cache. WM_SETICON borrows HICONs and a
/// supervised browser may outlive its particular launch task. Never destroy
/// the previous handles returned by WM_SETICON: those belong to the browser.
fn browser_icon(engine: EngineKind, pixels: u32) -> Option<usize> {
    type Cache = std::sync::Mutex<std::collections::HashMap<(EngineKind, u32), usize>>;
    static ICONS: std::sync::OnceLock<Cache> = std::sync::OnceLock::new();
    let mut icons = ICONS.get_or_init(Cache::default).lock().ok()?;
    if let Some(icon) = icons.get(&(engine, pixels)) {
        return Some(*icon);
    }
    let bytes = super::taskbar::icon_frame(engine, pixels);
    // CreateIconFromResourceEx requires a DWORD-aligned resource.
    let mut aligned = vec![0u32; bytes.len().div_ceil(4)];
    // SAFETY: allocated at least bytes.len() bytes, in a separate allocation.
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr(), aligned.as_mut_ptr().cast(), bytes.len()) };
    // SAFETY: the buffer holds an embedded RT_ICON resource and is live for
    // this synchronous call. The resulting handle is owned by this process.
    let icon = unsafe {
        CreateIconFromResourceEx(
            aligned.as_ptr().cast(),
            bytes.len() as u32,
            TRUE,
            0x0003_0000,
            pixels as i32,
            pixels as i32,
            0,
        )
    };
    if icon.is_null() {
        return None;
    }
    icons.insert((engine, pixels), icon as usize);
    Some(icon as usize)
}

// A blocking pool thread may already belong to an apartment. Only balance
// successful CoInitializeEx calls (including S_FALSE) on this same thread.
struct ComGuard;

impl Drop for ComGuard {
    fn drop(&mut self) {
        // SAFETY: only constructed on successful initialization below.
        unsafe { CoUninitialize() };
    }
}

struct TaskbarGroup {
    id: PROPVARIANT,
    // Drop the owned variant before releasing COM.
    _com: Option<ComGuard>,
}

impl TaskbarGroup {
    fn new(app_id: &str) -> ::windows::core::Result<Self> {
        // SAFETY: the reserved argument is null. This guard and all property
        // stores stay local to one synchronous pass, never across an await.
        let result = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        let com = if result == RPC_E_CHANGED_MODE {
            None // An existing apartment is usable and owned by another caller.
        } else {
            result.ok()?;
            Some(ComGuard)
        };
        // The shell expects VT_LPWSTR. PROPVARIANT::from(&str) makes VT_BSTR.
        let mut id = PROPVARIANT::default();
        // SAFETY: separate, live source and destination. Both own their strings.
        unsafe {
            PropVariantChangeType(
                &mut id,
                &PROPVARIANT::from(app_id),
                PVCHF_DEFAULT,
                VT_LPWSTR,
            )?;
        }
        Ok(Self { id, _com: com })
    }

    fn apply(&self, hwnd: HWND, pids: &HashSet<u32>) -> ::windows::core::Result<()> {
        // SAFETY: use only the enumerated browser window's property store.
        // Window stores apply SetValue immediately. Avoid notifying Explorer
        // on every poll, but restore the ID if the browser overwrote it.
        unsafe {
            let store: IPropertyStore = SHGetPropertyStoreForWindow(ShellWindow(hwnd))?;
            if !store
                .GetValue(&PKEY_AppUserModel_ID)
                .is_ok_and(|id| id == self.id)
                && browser_owns_window(hwnd, pids)
            {
                store.SetValue(&PKEY_AppUserModel_ID, &self.id)?;
            }
        }
        Ok(())
    }
}

fn browser_owns_window(hwnd: HWND, pids: &HashSet<u32>) -> bool {
    let mut owner = 0;
    // SAFETY: owner is writable. Stale window handles return zero.
    unsafe { GetWindowThreadProcessId(hwnd, &mut owner) != 0 && pids.contains(&owner) }
}

fn apply_browser_taskbar(
    hwnd: HWND,
    engine: EngineKind,
    pids: &HashSet<u32>,
    group: Option<&TaskbarGroup>,
) {
    let mut class = [0u16; 64];
    // SAFETY: both output buffers are valid, and these queries fail harmlessly
    // if a window disappears between enumeration and inspection.
    let len = unsafe { GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32) };
    let name = String::from_utf16_lossy(&class[..len as usize]);
    let browser = match engine {
        EngineKind::Chromium => name.starts_with("Chrome_WidgetWin_"),
        EngineKind::Camoufox => name == "MozillaWindowClass",
    };
    if !browser || !browser_owns_window(hwnd, pids) {
        return;
    }
    if let Some(group) = group {
        if let Err(error) = group.apply(hwnd, pids) {
            tracing::trace!(%error, "could not set browser taskbar group");
        }
    }
    // SAFETY: a stale HWND returns zero. Use a bounded set of DPI buckets.
    let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96);
    for (kind, base) in [(ICON_BIG, 32), (ICON_SMALL, 16)] {
        let desired = (base * dpi + 48) / 96;
        let size = [16u32, 20, 24, 32, 40, 48, 64, 80, 96, 128]
            .into_iter()
            .min_by_key(|size| size.abs_diff(desired))
            .unwrap();
        let Some(icon) = browser_icon(engine, size) else {
            continue;
        };
        let mut current = 0usize;
        // SAFETY: use only documented scalar messages on browser-owned
        // windows. A busy UI thread must never block profile stop or launch.
        unsafe {
            if !browser_owns_window(hwnd, pids) {
                return;
            }
            if SendMessageTimeoutW(
                hwnd,
                WM_GETICON,
                kind as usize,
                dpi as isize,
                SMTO_ABORTIFHUNG | SMTO_ERRORONEXIT,
                80,
                &mut current,
            ) == 0
            {
                return;
            }
            if current != icon && browser_owns_window(hwnd, pids) {
                SendMessageTimeoutW(
                    hwnd,
                    WM_SETICON,
                    kind as usize,
                    icon as isize,
                    SMTO_ABORTIFHUNG | SMTO_ERRORONEXIT,
                    80,
                    ptr::null_mut(),
                );
            }
        }
    }
}

impl InnerHandle {
    pub(super) fn refresh_taskbar(&self, pid: u32, engine: EngineKind, app_id: &str) {
        let pids = self.collect_target_pids(Some(pid));
        let windows = process_windows(&pids).primary;
        if windows.is_empty() {
            return;
        }
        // Icons still work when the shell property system is unavailable.
        let group = TaskbarGroup::new(app_id).ok();
        for hwnd in windows {
            apply_browser_taskbar(hwnd, engine, &pids, group.as_ref());
        }
    }
}

fn post_wm_close_to_pids(
    target_pids: &HashSet<u32>,
    already_signaled: &mut HashSet<usize>,
) -> usize {
    let ctx = process_windows(target_pids);
    let targets = if !ctx.primary.is_empty() || !already_signaled.is_empty() {
        &ctx.primary
    } else {
        &ctx.tool_fallback
    };

    let mut sent = 0usize;
    for &hwnd in targets {
        let key = hwnd as usize;
        if already_signaled.insert(key) {
            // Asynchronous `PostMessageW` avoids blocking if the target browser UI thread is hung.
            // SAFETY: `hwnd` is a top-level window handle enumerated for the child process tree;
            // if the window closed concurrently, `PostMessageW` safely returns 0.
            let ok = unsafe { PostMessageW(hwnd, WM_CLOSE, 0, 0) };
            if ok != 0 {
                sent += 1;
            }
        }
    }
    sent
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::process::Stdio;

    #[test]
    fn browser_taskbar_group_and_icons_attach_to_matching_native_windows_only() {
        use super::super::taskbar::profile_app_id;
        use uuid::Uuid;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DefWindowProcW, DestroyWindow, RegisterClassW, SendMessageW,
            UnregisterClassW, WNDCLASSW, WS_OVERLAPPEDWINDOW,
        };
        let group = TaskbarGroup::new(&profile_app_id(Uuid::from_u128(1))).unwrap();
        let other_group = TaskbarGroup::new(&profile_app_id(Uuid::from_u128(2))).unwrap();
        assert_eq!(group.id.vt(), VT_LPWSTR);
        for (class, engine, other) in [
            (
                "Chrome_WidgetWin_1",
                EngineKind::Chromium,
                EngineKind::Camoufox,
            ),
            (
                "MozillaWindowClass",
                EngineKind::Camoufox,
                EngineKind::Chromium,
            ),
        ] {
            let name: Vec<_> = class.encode_utf16().chain([0]).collect();
            let wc = WNDCLASSW {
                lpfnWndProc: Some(DefWindowProcW),
                lpszClassName: name.as_ptr(),
                ..Default::default()
            };
            // SAFETY: this thread owns the hidden test window, and all strings
            // remain live until the class is unregistered below.
            unsafe {
                assert_ne!(RegisterClassW(&wc), 0);
                let hwnd = CreateWindowExW(
                    0,
                    name.as_ptr(),
                    name.as_ptr(),
                    WS_OVERLAPPEDWINDOW,
                    0,
                    0,
                    100,
                    100,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    wc.hInstance,
                    ptr::null(),
                );
                assert!(!hwnd.is_null());
                let pids = HashSet::from([std::process::id()]);
                let get = |kind| SendMessageW(hwnd, WM_GETICON, kind as usize, 0);
                let original = get(ICON_BIG);
                let store: IPropertyStore = SHGetPropertyStoreForWindow(ShellWindow(hwnd)).unwrap();
                let current_group = || store.GetValue(&PKEY_AppUserModel_ID).unwrap();
                store
                    .SetValue(&PKEY_AppUserModel_ID, &other_group.id)
                    .unwrap();
                apply_browser_taskbar(hwnd, engine, &HashSet::new(), Some(&group));
                apply_browser_taskbar(hwnd, other, &pids, Some(&group));
                assert_eq!(get(ICON_BIG), original);
                assert_eq!(current_group(), other_group.id);
                apply_browser_taskbar(hwnd, engine, &pids, None);
                assert_ne!(get(ICON_BIG), 0);
                assert_ne!(get(ICON_SMALL), 0);
                assert_ne!(get(ICON_BIG), original);
                assert_eq!(current_group(), other_group.id);
                apply_browser_taskbar(hwnd, engine, &pids, Some(&group));
                assert_eq!(current_group(), group.id);
                // Emulate a browser reasserting its own ID after startup.
                store
                    .SetValue(&PKEY_AppUserModel_ID, &other_group.id)
                    .unwrap();
                apply_browser_taskbar(hwnd, engine, &pids, Some(&group));
                assert_eq!(current_group(), group.id);
                store
                    .SetValue(&PKEY_AppUserModel_ID, &PROPVARIANT::default())
                    .unwrap();
                drop(store);
                assert_ne!(DestroyWindow(hwnd), 0);
                assert_ne!(UnregisterClassW(name.as_ptr(), wc.hInstance), 0);
            }
        }
    }

    #[test]
    fn taskbar_group_reaches_a_separate_browser_process() {
        use super::super::taskbar::profile_app_id;
        use windows_sys::Win32::UI::WindowsAndMessaging::{
            CreateWindowExW, DestroyWindow, PeekMessageW, MSG, PM_NOREMOVE, WS_OVERLAPPEDWINDOW,
        };
        // The manager and browser do not share a process. Read the property
        // back from the window owner's process, not just the writer's store.
        const HELPER: &str = "CFM_TEST_TASKBAR_CHILD";
        let group = TaskbarGroup::new(&profile_app_id(uuid::Uuid::from_u128(3))).unwrap();
        if let Some(dir) = std::env::var_os(HELPER) {
            // SAFETY: the child owns this hidden, built-in STATIC window.
            unsafe {
                let hwnd = CreateWindowExW(
                    0,
                    windows_sys::core::w!("STATIC"),
                    ptr::null(),
                    WS_OVERLAPPEDWINDOW,
                    0,
                    0,
                    100,
                    100,
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null(),
                );
                assert!(!hwnd.is_null());
                let dir = std::path::PathBuf::from(dir);
                fs::write(dir.join("handle"), (hwnd as usize).to_string()).unwrap();
                let mut msg = MSG::default();
                for _ in 0..200 {
                    PeekMessageW(&mut msg, hwnd, 0, 0, PM_NOREMOVE);
                    let store: IPropertyStore =
                        SHGetPropertyStoreForWindow(ShellWindow(hwnd)).unwrap();
                    if store
                        .GetValue(&PKEY_AppUserModel_ID)
                        .is_ok_and(|id| id == group.id)
                    {
                        store
                            .SetValue(&PKEY_AppUserModel_ID, &PROPVARIANT::default())
                            .unwrap();
                        DestroyWindow(hwnd);
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
                DestroyWindow(hwnd);
            }
            panic!("child did not observe the supervisor's taskbar group");
        }
        let dir = tempfile::tempdir().unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("taskbar_group_reaches_a_separate_browser_process")
            .env(HELPER, dir.path())
            .spawn()
            .unwrap();
        let pids = HashSet::from([child.id()]);
        let mut applied = false;
        for _ in 0..160 {
            if let Some(handle) = fs::read_to_string(dir.path().join("handle"))
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
            {
                let hwnd = handle as HWND;
                assert!(browser_owns_window(hwnd, &pids));
                group.apply(hwnd, &pids).unwrap();
                applied = true;
                break;
            }
            if child.try_wait().unwrap().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        assert!(child.wait().unwrap().success());
        assert!(applied, "child did not create its test window");
    }

    #[test]
    fn scale_work_area_to_logical_handles_common_dpi_scales_and_invalid_inputs() {
        // 1080p @ 100% (48px taskbar)
        assert_eq!(
            scale_work_area_to_logical(1920, 1032, 96, 96),
            Some(ScreenWorkArea {
                width: 1920,
                height: 1032
            })
        );
        // 1440p @ 125% (120 DPI)
        assert_eq!(
            scale_work_area_to_logical(2560, 1380, 120, 120),
            Some(ScreenWorkArea {
                width: 2048,
                height: 1104
            })
        );
        // 1440p @ 150% (144 DPI)
        assert_eq!(
            scale_work_area_to_logical(2560, 1368, 144, 144),
            Some(ScreenWorkArea {
                width: 1707,
                height: 912
            })
        );
        // 4K @ 200% (192 DPI)
        assert_eq!(
            scale_work_area_to_logical(3840, 2160, 192, 192),
            Some(ScreenWorkArea {
                width: 1920,
                height: 1080
            })
        );
        // Invalid DPI falls back safely to 96 DPI instead of panicking or dividing by zero
        assert_eq!(
            scale_work_area_to_logical(1920, 1080, 0, 9999),
            Some(ScreenWorkArea {
                width: 1920,
                height: 1080
            })
        );
        // Zero / negative rect returns None
        assert_eq!(scale_work_area_to_logical(0, 1080, 96, 96), None);
        assert_eq!(scale_work_area_to_logical(1920, -1, 96, 96), None);
    }

    #[test]
    fn primary_monitor_logical_work_area_returns_positive_bounds_when_attached() {
        if let Some(area) = primary_monitor_logical_work_area() {
            assert!(area.width >= 320, "unexpected tiny width {}", area.width);
            assert!(area.height >= 240, "unexpected tiny height {}", area.height);
        }
    }

    #[test]
    fn scale_factor_from_dpi_maps_standard_windows_scales_safely() {
        assert_eq!(scale_factor_from_dpi(96), Some(1.0));
        assert_eq!(scale_factor_from_dpi(120), Some(1.25));
        assert_eq!(scale_factor_from_dpi(144), Some(1.5));
        assert_eq!(scale_factor_from_dpi(168), Some(1.75));
        assert_eq!(scale_factor_from_dpi(192), Some(2.0));
        assert_eq!(scale_factor_from_dpi(0), None);
        assert_eq!(scale_factor_from_dpi(9999), None);
    }

    #[tokio::test]
    async fn terminate_gracefully_closes_gui_window_via_wm_close_before_escalation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ready_file = dir.path().join("ready.txt");
        let closed_file = dir.path().join("closed.txt");
        let script_path = dir.path().join("gui_window.ps1");

        // Tiny non-activating WinForms window that writes a flush marker on `FormClosing`
        // (triggered ONLY by graceful WM_CLOSE, NEVER by TerminateJobObject).
        let script = format!(
            "Add-Type -AssemblyName System.Windows.Forms\n\
             $f = New-Object System.Windows.Forms.Form\n\
             $f.Width = 120\n\
             $f.Height = 80\n\
             $f.ShowInTaskbar = $false\n\
             $f.StartPosition = 'Manual'\n\
             $f.Left = -32000\n\
             $f.Top = -32000\n\
             $f.add_Shown({{ [System.IO.File]::WriteAllText('{ready}', 'ready') }})\n\
             $f.add_FormClosing({{ [System.IO.File]::WriteAllText('{closed}', 'graceful') }})\n\
             [System.Windows.Forms.Application]::Run($f)\n\
             exit 0\n",
            ready = ready_file.display().to_string().replace('\'', "''"),
            closed = closed_file.display().to_string().replace('\'', "''"),
        );
        fs::write(&script_path, script).expect("write ps1");

        let mut cmd = tokio::process::Command::new("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&script_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

        let mut child = cmd.spawn().expect("spawn powershell gui helper");
        let handle = InnerHandle::attach(&child).expect("attach job");

        // Wait up to 8s for the WinForms window to finish showing on loaded CI machines.
        let mut ready = false;
        for _ in 0..160 {
            if ready_file.is_file() {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(ready, "GUI test window did not become ready in time");

        handle
            .terminate_gracefully(&mut child, Duration::from_secs(5))
            .await
            .expect("terminate_gracefully");

        let status = child
            .try_wait()
            .expect("try_wait")
            .expect("child must have exited");
        assert!(
            status.success(),
            "expected clean exit code 0 after WM_CLOSE, got {status:?}"
        );
        assert_eq!(
            fs::read_to_string(&closed_file).expect("flush marker must be written on WM_CLOSE"),
            "graceful"
        );
        if let Some(ref job) = handle.job {
            assert!(query_job_process_ids(job.0).is_empty());
        }
    }

    #[tokio::test]
    async fn terminate_gracefully_escalates_to_job_kill_when_grace_period_expires() {
        let mut cmd = tokio::process::Command::new("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Start-Sleep -Seconds 60",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

        let mut child = cmd.spawn().expect("spawn sleeper");
        let handle = InnerHandle::attach(&child).expect("attach job");

        let start = tokio::time::Instant::now();
        handle
            .terminate_gracefully(&mut child, Duration::from_millis(200))
            .await
            .expect("escalated terminate");
        let elapsed = start.elapsed();

        assert!(
            elapsed >= Duration::from_millis(150),
            "should wait through grace period before hard kill (elapsed={elapsed:?})"
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "forced escalation took too long (elapsed={elapsed:?})"
        );
        let status = child
            .try_wait()
            .expect("try_wait")
            .expect("child must be dead after escalation");
        assert!(!status.success());
        if let Some(ref job) = handle.job {
            assert!(query_job_process_ids(job.0).is_empty());
        }
    }
}
