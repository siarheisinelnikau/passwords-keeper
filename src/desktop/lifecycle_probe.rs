//! Measures real frame production across one bounded desktop lifecycle.

use super::intro_capture::Capture;
use crate::ui::Splash;
use std::{
    collections::BTreeMap,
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
    capture: Option<Capture>,
    native_events: BTreeMap<&'static str, u64>,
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
    Skip,
    Startup,
    Visible,
    Hidden,
    Restored,
}

pub enum Action {
    Wait,
    SkipSplash,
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
        let skip = args.iter().any(|arg| arg == "--diagnostics-skip-splash");
        let capture = args
            .iter()
            .position(|arg| arg == "--diagnostics-splash-frames")
            .map(|index| {
                let dir = args
                    .get(index + 1)
                    .ok_or_else(|| io::Error::other("A new frame directory is required"))?;
                Capture::start(dir.into())
            })
            .transpose()?;
        Ok(Some(Self {
            log,
            deadline: since + Duration::from_millis(if skip { 340 } else { 2000 }),
            phase: if skip { Phase::Skip } else { Phase::Startup },
            since,
            prior: Stats::default(),
            capture,
            native_events: BTreeMap::new(),
        }))
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    pub fn is_capturing(&self) -> bool {
        self.capture.is_some()
    }

    pub fn capture(
        &mut self,
        at: Instant,
        size: winit::dpi::PhysicalSize<u32>,
        pixels: Vec<u8>,
        handoff: bool,
    ) -> io::Result<()> {
        if let Some(capture) = &mut self.capture {
            capture.record(at, size, pixels, handoff)?;
        }
        if handoff && let Some(capture) = self.capture.take() {
            capture.finish()?;
        }
        Ok(())
    }

    pub fn splash(&mut self, kind: Splash, event: &str, visible: Duration) {
        let _ = writeln!(
            self.log,
            "splash={kind:?} event={event} visible_ms={}",
            visible.as_millis()
        );
    }

    pub fn native_event(&mut self, event: &'static str) {
        *self.native_events.entry(event).or_default() += 1;
    }

    pub fn advance(
        &mut self,
        stats: Stats,
        visible: Option<bool>,
        causes: &[egui::RepaintCause],
    ) -> io::Result<Action> {
        let now = Instant::now();
        let (phase, next, seconds, action) = match self.phase {
            Phase::Skip => ("skip_request", Phase::Startup, 2, Action::SkipSplash),
            Phase::Startup => ("startup", Phase::Visible, 6, Action::Wait),
            Phase::Visible => ("visible_idle", Phase::Hidden, 6, Action::Hide),
            Phase::Hidden => ("hidden", Phase::Restored, 2, Action::Restore),
            Phase::Restored => ("restored", Phase::Restored, 0, Action::Exit),
        };
        writeln!(
            self.log,
            "phase={phase} visible={visible:?} elapsed_ms={} frames={} raster_us={} present_us={} launch_splashes={} tray_splashes={} egui_requests={} native_requests={} native_events={:?} last_repaint_causes={causes:?}",
            now.duration_since(self.since).as_millis(),
            stats.frames - self.prior.frames,
            (stats.raster - self.prior.raster).as_micros(),
            (stats.present - self.prior.present).as_micros(),
            stats.launch_splashes - self.prior.launch_splashes,
            stats.tray_splashes - self.prior.tray_splashes,
            stats.egui_requests - self.prior.egui_requests,
            stats.native_requests - self.prior.native_requests,
            std::mem::take(&mut self.native_events),
        )?;
        self.phase = next;
        self.since = now;
        self.prior = stats;
        self.deadline = now + Duration::from_secs(seconds);
        Ok(action)
    }
}
