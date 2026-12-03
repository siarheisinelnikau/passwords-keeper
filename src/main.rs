#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
#[cfg(windows)]
mod desktop;
#[cfg(windows)]
mod instance;
#[cfg(windows)]
mod preferences_worker;
#[cfg(windows)]
mod ui;
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match passwords_keeper::updates::run_helper(&args) {
        Ok(true) => return,
        Err(error) => {
            #[cfg(windows)]
            passwords_keeper::native::error_dialog(&error.to_string());
            return;
        }
        Ok(false) => {}
    }
    #[cfg(windows)]
    if let Err(error) = start_desktop(&args) {
        passwords_keeper::native::error_dialog(&error.to_string());
    }
    #[cfg(not(windows))]
    eprintln!("Passwords Keeper currently supports Windows only.");
}

#[cfg(windows)]
fn start_desktop(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let launched_at = std::time::Instant::now();
    let settings = passwords_keeper::settings::Settings::path();
    let start_in_tray = args.iter().any(|arg| arg == "--tray");
    let Some(primary) = instance::acquire(&settings, !start_in_tray)? else {
        return Ok(());
    };
    passwords_keeper::updates::cleanup_helper(args);
    desktop::run(&primary, &settings, start_in_tray, launched_at)
}
