//! Measures real frame production across one bounded desktop lifecycle.

use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    time::{Duration, Instant},
};

pub struct Probe {
    log: File,
    deadline: Instant,
    phase: Phase,
    since: Instant,
    prior: Stats,
}

#[derive(Clone, Copy, Default)]
pub struct Stats {
    pub frames: u64,
    pub launch_splashes: u64,
    pub tray_splashes: u64,
    pub egui_requests: u64,
    pub native_requests: u64,
    pub raster: Duration,
    pub present: Duration,
}

enum Phase {
    Startup,
    Visible,
    Hidden,
    Restored,
}

pub enum Action {
    Wait,
    Hide,
    Restore,
    Exit,
}

impl Probe {
    pub fn from_args() -> io::Result<Option<Self>> {
        let args: Vec<_> = std::env::args_os().collect();
        let Some(index) = args.iter().position(|arg| arg == "--diagnostics-lifecycle") else {
            return Ok(None);
        };
        let destination = args
            .get(index + 1)
            .ok_or_else(|| io::Error::other("A new diagnostics log path is required"))?;
        let mut log = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination)?;
        writeln!(
            log,
            "renderer=egui_software_backend presentation=softbuffer/Win32"
        )?;
        let since = Instant::now();
        Ok(Some(Self {
            log,
            deadline: since + Duration::from_secs(2),
            phase: Phase::Startup,
            since,
            prior: Stats::default(),
        }))
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    pub fn advance(
        &mut self,
        stats: Stats,
        visible: Option<bool>,
        causes: &[egui::RepaintCause],
    ) -> io::Result<Action> {
        let now = Instant::now();
        let (phase, next, seconds, action) = match self.phase {
            Phase::Startup => ("startup", Phase::Visible, 6, Action::Wait),
            Phase::Visible => ("visible_idle", Phase::Hidden, 6, Action::Hide),
            Phase::Hidden => ("hidden", Phase::Restored, 2, Action::Restore),
            Phase::Restored => ("restored", Phase::Restored, 0, Action::Exit),
        };
        writeln!(
            self.log,
            "phase={phase} visible={visible:?} elapsed_ms={} frames={} raster_us={} present_us={} launch_splashes={} tray_splashes={} egui_requests={} native_requests={} last_repaint_causes={causes:?}",
            now.duration_since(self.since).as_millis(),
            stats.frames - self.prior.frames,
            (stats.raster - self.prior.raster).as_micros(),
            (stats.present - self.prior.present).as_micros(),
            stats.launch_splashes - self.prior.launch_splashes,
            stats.tray_splashes - self.prior.tray_splashes,
            stats.egui_requests - self.prior.egui_requests,
            stats.native_requests - self.prior.native_requests,
        )?;
        self.phase = next;
        self.since = now;
        self.prior = stats;
        self.deadline = now + Duration::from_secs(seconds);
        Ok(action)
    }
}
