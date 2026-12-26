//! V1093 local consent. This module never changes an existing credential on
//! enable, switches authentication mode mid-session, or installs a service.
use hbb_common::{config, password_security as password};
use std::sync::Mutex;

static ACTION: Mutex<()> = Mutex::new(());

fn is_rogoremote() -> bool {
    config::APP_NAME.read().unwrap().as_str() == "RogoRemote"
}

fn settings_allowed() -> bool {
    is_rogoremote() && !config::is_disable_settings() && !config::is_outgoing_only()
}

fn user_supported() -> std::io::Result<bool> {
    #[cfg(target_os = "macos")]
    return Ok(password::rogoremote_macos_user_scope_supported());
    #[cfg(target_os = "windows")]
    return password::rogoremote_windows_user_scope_supported();
}

fn prepared() -> std::io::Result<bool> {
    #[cfg(target_os = "macos")]
    return password::rogoremote_macos_activation_prepared();
    #[cfg(target_os = "windows")]
    return password::rogoremote_windows_activation_prepared();
}

fn prepare() -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    return password::prepare_macos_rogoremote_activation();
    #[cfg(target_os = "windows")]
    return password::prepare_windows_rogoremote_activation();
}

fn state() -> &'static str {
    if !is_rogoremote() { return "unsupported"; }
    if password::persistent_access_selected() {
        return if password::temporary_password().is_empty() { "error" } else { "active" };
    }
    if !settings_allowed() { return "unsupported"; }
    match user_supported() {
        Ok(true) => {},
        Ok(false) => return "unsupported",
        Err(_) => return "error",
    }
    match prepared() {
        Ok(true) => "pending",
        Ok(false) => "temporary",
        Err(_) => "error",
    }
}

// Local authenticated IPC only. Serialize with the manual action so a
// persistent rotation cannot publish an old password with a new state.
pub(crate) fn snapshot() -> String {
    let _guard = match ACTION.lock() {
        Ok(guard) => guard,
        Err(_) => return r#"{"state":"error","password":""}"#.to_owned(),
    };
    let state = state();
    let value = if matches!(state, "active" | "temporary" | "pending" | "unsupported")
        && is_rogoremote()
    {
        password::temporary_password()
    } else {
        String::new()
    };
    serde_json::json!({"state": state, "password": value}).to_string()
}

// Invoked exclusively by an already authorized main local IPC connection.
// The UI requires a separate explicit confirmation before sending an action.
pub(crate) fn action(request: &str) -> bool {
    if !settings_allowed() { return false; }
    let _guard = match ACTION.lock() {
        Ok(guard) => guard,
        Err(_) => return false,
    };
    match (request, state()) {
        ("enable", "active" | "pending") => true,
        ("enable", "temporary") => prepare().is_ok(),
        ("rotate", "active" | "temporary" | "unsupported") => {
            password::regenerate_temporary_password()
        },
        _ => false,
    }
}
