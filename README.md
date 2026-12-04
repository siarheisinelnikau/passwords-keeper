# Passwords Keeper

Passwords Keeper is a portable Windows x64 password manager for local, encrypted KeePass KDBX 4.0 vaults. Open or create a vault with a master password, a key file, or both. Search and organize entries, generate passwords, and keep attachments inside the encrypted vault.

## Download and use

Download the latest published Windows executable and its matching SHA-256 file from [GitHub Releases](https://github.com/siarheisinelnikau/passwords-keeper/releases). Run the executable, then choose **Open vault** or **Create vault**.

Use **Settings → Updates** to see your version, control startup checks, or check for and install an update. **Hide to tray** locks the open vault and hides the window. Open the app again or select it in the tray to return to the same window.

Use **Show splash screen on launch** in **Settings → Appearance** for an ordinary launch, including opening the executable or a shortcut while Passwords Keeper is hidden. **Show splash screen when opening from tray** applies to clicking the tray icon or choosing **Open** from its menu. An ordinary launch shows the splash by default. Launch the executable with `--tray` to start quietly in the notification area.

The splash screen shows a steel padlock that its key unlocks before the vault screen opens from the keyhole. Click, tap, or press a key to go straight to its ending. Passwords Keeper opens immediately when **Reduce motion** is on or Windows animation effects are off.

Choose **Dark** or **Light** in **Settings → Appearance**. Dark is the default for a fresh profile. Passwords Keeper remembers the main window's position and size and fits it within the available desktop when the display layout changes.

## Screenshots

![Splash screen with the unlocked steel padlock, the app name and a row of password dots resolved into a check](docs/screenshots/launch.jpg)

![Dark home screen with centred Open vault and Create vault actions](docs/screenshots/home-dark.jpg)

![Light home screen with centred Open vault and Create vault actions](docs/screenshots/home-light.jpg)

![Vault workspace with an example entry and a masked password](docs/screenshots/vault.png)

![Settings in the light theme, showing both splash controls, security, and updates](docs/screenshots/settings-light.jpg)

## Build and verify

Use Rust 1.96.1 and the Windows MSVC build tools. Run the following in PowerShell.

```powershell
cargo fmt -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets -- --test-threads 2
./tools/package.ps1
```

The package script writes the executable and its SHA-256 file to `dist`. With Pillow installed, `python tools/verify_package.py <path-to-exe>` checks the Windows machine type, GUI subsystem, runtime imports, and embedded icon.

The screenshots come from the production software renderer. The vault workspace shows an in-memory sample. To reproduce that view, set `PASSWORDS_KEEPER_CAPTURE_DIR` to an output directory and run `cargo test --locked --bin passwords-keeper ui::capture::capture_screens -- --exact --ignored`.

## License

Licensed under [GPL-3.0-or-later](LICENSE). See the [third-party notices](assets/third-party-licenses.txt) for bundled libraries.
