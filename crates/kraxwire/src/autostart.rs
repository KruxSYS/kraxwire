//! "Start with Windows": the logon scheduled task "Kraxwire GUI" with highest privileges
//! (plan.md §8), so the GUI starts elevated and minimised to the tray without a UAC prompt.
//! Creating or deleting it needs administrator rights.

#[cfg_attr(not(windows), allow(dead_code))]
pub const TASK: &str = "Kraxwire GUI";

/// The schtasks arguments that create the task for `exe`.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn create_args(exe: &str) -> Vec<String> {
    vec![
        "/Create".into(),
        "/F".into(),
        "/TN".into(),
        TASK.into(),
        "/SC".into(),
        "ONLOGON".into(),
        "/RL".into(),
        "HIGHEST".into(),
        "/TR".into(),
        format!("\"{exe}\" --minimized"),
    ]
}

#[cfg(windows)]
fn schtasks(args: &[String]) -> std::io::Result<std::process::Output> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    std::process::Command::new("schtasks.exe")
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
}

/// `Some(enabled)` on Windows, `None` where autostart is not available.
#[cfg(windows)]
pub fn query() -> Option<bool> {
    schtasks(&["/Query".into(), "/TN".into(), TASK.into()])
        .ok()
        .map(|o| o.status.success())
}

#[cfg(not(windows))]
pub fn query() -> Option<bool> {
    None
}

#[cfg(windows)]
pub fn set(on: bool) -> Result<(), String> {
    let args = if on {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        create_args(&exe.to_string_lossy())
    } else {
        vec!["/Delete".into(), "/F".into(), "/TN".into(), TASK.into()]
    };
    let o = schtasks(&args).map_err(|e| e.to_string())?;
    if o.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&o.stderr).trim().to_string())
    }
}

#[cfg(not(windows))]
pub fn set(_on: bool) -> Result<(), String> {
    Err("Start with Windows is only available on Windows".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_runs_the_gui_minimised_with_highest_privileges() {
        let a = create_args(r"C:\Program Files\Kraxwire\kraxwire.exe");
        assert!(a.windows(2).any(|w| w == ["/RL", "HIGHEST"]));
        assert!(a.windows(2).any(|w| w == ["/SC", "ONLOGON"]));
        assert_eq!(
            a.last().unwrap(),
            "\"C:\\Program Files\\Kraxwire\\kraxwire.exe\" --minimized"
        );
    }
}
