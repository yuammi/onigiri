//! Windows manager lifecycle. Hiding never invokes browser shutdown or detachment.

use cfm_domain::{AppError, BrandConfig, ErrorCode};
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    AppHandle, Manager, Window,
};

const TRAY_ID: &str = "manager-background";
const SHOW: &str = "manager-tray-show";
const QUIT: &str = "manager-tray-quit";

fn tray_error(_: tauri::Error) -> AppError {
    AppError::new(ErrorCode::InternalError).with_param("detail", "tray_unavailable")
}

fn restore(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

pub(super) fn hide(window: &Window, restore_label: &str, quit_label: &str) -> Result<(), AppError> {
    let app = window.app_handle();
    let show =
        MenuItem::with_id(app, SHOW, restore_label, true, None::<&str>).map_err(tray_error)?;
    let quit = MenuItem::with_id(app, QUIT, quit_label, true, None::<&str>).map_err(tray_error)?;
    let menu = Menu::with_items(app, &[&show, &quit]).map_err(tray_error)?;

    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        // Refresh native menu text if the user switched language since the last hide.
        tray.set_menu(Some(menu)).map_err(tray_error)?;
    } else {
        let icon = app.default_window_icon().cloned().ok_or_else(|| {
            AppError::new(ErrorCode::InternalError).with_param("detail", "tray_icon_missing")
        })?;
        TrayIconBuilder::with_id(TRAY_ID)
            .icon(icon)
            .tooltip(BrandConfig::embedded().app_name.as_str())
            .menu(&menu)
            .show_menu_on_left_click(false)
            .on_tray_icon_event(|tray, event| {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = event
                {
                    restore(tray.app_handle());
                }
            })
            .on_menu_event(|app, event| match event.id.as_ref() {
                SHOW => restore(app),
                QUIT => {
                    // Never destroy a hidden window: its draft guard and normal shutdown
                    // must still run. Closing requests the same dialog as X / Alt+F4.
                    restore(app);
                    if let Some(window) = app.get_webview_window("main") {
                        let _ = window.close();
                    }
                }
                _ => {}
            })
            .build(app)
            .map_err(tray_error)?;
    }
    // Hide only after successfully registering a usable restore route.
    window.hide().map_err(tray_error)
}
