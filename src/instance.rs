//! Owns the desktop instance for one settings profile and relays reopen requests.

use std::{
    fs::{self, File, OpenOptions, TryLockError},
    io,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::Path,
    ptr,
    thread::{self, JoinHandle},
};

use sha2::{Digest, Sha256};
use windows_sys::Win32::{
    Foundation::{HANDLE, WAIT_OBJECT_0},
    System::Threading::{CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects},
};

pub struct Primary {
    activation: OwnedHandle,
    // Keep ownership until the UI and all profile workers have shut down.
    _profile_lock: File,
}

pub fn acquire(settings: &Path, activate_existing: bool) -> io::Result<Option<Primary>> {
    let profile = settings
        .parent()
        .ok_or_else(|| io::Error::other("Missing settings directory"))?;
    fs::create_dir_all(profile)?;
    let profile = profile.canonicalize()?;
    let digest = Sha256::digest(profile.as_os_str().as_encoded_bytes());
    // Windows can only restore a window from the current interactive session.
    // Create the event before taking the profile lock so a cold-start signal is retained.
    let name: Vec<_> = format!("Local\\PasswordsKeeper.Activate.{digest:x}")
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let activation = create_event(name.as_ptr())?;
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(profile.join("instance.lock"))?;
    match lock.try_lock() {
        Ok(()) => Ok(Some(Primary {
            activation,
            _profile_lock: lock,
        })),
        Err(TryLockError::WouldBlock) => {
            if activate_existing {
                signal(&activation)?;
            }
            Ok(None)
        }
        Err(TryLockError::Error(error)) => Err(error),
    }
}

impl Primary {
    pub fn listen(&self, activate: impl Fn() + Send + 'static) -> io::Result<Listener> {
        let activation = self.activation.try_clone()?;
        let stop = create_event(ptr::null())?;
        let stop_wait = stop.try_clone()?;
        let worker = thread::Builder::new()
            .name("instance-activation".into())
            .spawn(move || {
                let handles = [stop_wait.as_raw_handle(), activation.as_raw_handle()];
                // Both owned handles outlive the wait. The stop event has priority.
                while unsafe {
                    WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, INFINITE)
                } == WAIT_OBJECT_0 + 1
                {
                    activate();
                }
            })?;
        Ok(Listener {
            stop,
            worker: Some(worker),
        })
    }
}

pub struct Listener {
    stop: OwnedHandle,
    worker: Option<JoinHandle<()>>,
}

impl Drop for Listener {
    fn drop(&mut self) {
        if signal(&self.stop).is_ok()
            && let Some(worker) = self.worker.take()
        {
            let _ = worker.join();
        }
    }
}

fn create_event(name: *const u16) -> io::Result<OwnedHandle> {
    // The name is either a valid terminated UTF-16 string or null for a private event.
    let handle: HANDLE = unsafe { CreateEventW(ptr::null(), 0, 0, name) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    // CreateEventW gives the caller an owned handle.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn signal(event: &OwnedHandle) -> io::Result<()> {
    // The owned handle remains live through this call.
    if unsafe { SetEvent(event.as_raw_handle()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        process::{Child, Command, Stdio},
        time::{Duration, Instant},
    };

    struct Probe(Child);

    impl Drop for Probe {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
    }

    fn spawn(dir: &Path, id: &str) -> Probe {
        Probe(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "instance::tests::probe", "--ignored"])
                .env("PASSWORDS_KEEPER_TEST_PROFILE", dir)
                .env("PASSWORDS_KEEPER_TEST_PROBE", id)
                .stdout(Stdio::null())
                .spawn()
                .unwrap(),
        )
    }

    fn wait_for<T>(mut condition: impl FnMut() -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            if let Some(result) = condition() {
                return result;
            }
            assert!(Instant::now() < deadline, "instance probe timed out");
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    #[ignore = "child process for the instance lifecycle test"]
    fn probe() {
        let dir =
            std::path::PathBuf::from(std::env::var_os("PASSWORDS_KEEPER_TEST_PROFILE").unwrap());
        let id = std::env::var("PASSWORDS_KEEPER_TEST_PROBE").unwrap();
        let primary = acquire(&dir.join("settings.json"), id != "quiet").unwrap();
        let state = if primary.is_some() {
            "primary"
        } else {
            "secondary"
        };
        fs::write(dir.join(format!("{id}.{state}")), b"").unwrap();
        if let Some(primary) = primary {
            let activated = dir.join(format!("{id}.activated"));
            let _listener = primary
                .listen(move || fs::write(&activated, b"").unwrap())
                .unwrap();
            wait_for(|| dir.join(format!("{id}.stop")).exists().then_some(()));
        }
    }

    #[test]
    fn cross_process_ownership_activation_and_restart() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let mut first = spawn(dir, "first");
        let mut second = spawn(dir, "second");
        let first_won = wait_for(|| {
            if dir.join("first.primary").exists() && dir.join("second.secondary").exists() {
                Some(true)
            } else if dir.join("second.primary").exists() && dir.join("first.secondary").exists() {
                Some(false)
            } else {
                None
            }
        });
        let (primary_id, primary, secondary) = if first_won {
            ("first", &mut first, &mut second)
        } else {
            ("second", &mut second, &mut first)
        };
        assert!(wait_for(|| secondary.0.try_wait().unwrap()).success());
        wait_for(|| {
            dir.join(format!("{primary_id}.activated"))
                .exists()
                .then_some(())
        });
        fs::write(dir.join(format!("{primary_id}.stop")), b"").unwrap();
        assert!(wait_for(|| primary.0.try_wait().unwrap()).success());

        let mut restarted = spawn(dir, "restarted");
        wait_for(|| dir.join("restarted.primary").exists().then_some(()));
        restarted.0.kill().unwrap();
        restarted.0.wait().unwrap();

        let settings = dir.join("settings.json");
        let primary = acquire(&settings, true).unwrap().unwrap();
        let mut duplicate = spawn(dir, "duplicate");
        assert!(wait_for(|| duplicate.0.try_wait().unwrap()).success());
        assert!(dir.join("duplicate.secondary").is_file());
        let (sender, receiver) = std::sync::mpsc::channel();
        let _listener = primary
            .listen(move || {
                let _ = sender.send(());
            })
            .unwrap();
        receiver.recv_timeout(Duration::from_secs(2)).unwrap();
        let mut quiet = spawn(dir, "quiet");
        assert!(wait_for(|| quiet.0.try_wait().unwrap()).success());
        assert!(dir.join("quiet.secondary").is_file());
        assert_eq!(
            receiver.recv_timeout(Duration::from_millis(250)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout)
        );
        assert!(!settings.exists());
    }
}
