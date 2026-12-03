//! Measures real frame production across one bounded desktop lifecycle.

use super::{Opening, OpeningSource, intro_capture::Capture};
use passwords_keeper::native::TrayOpen;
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
    capture_source: OpeningSource,
    restore: Option<TrayOpen>,
    fast_cycle: bool,
    minimize: bool,
    compact: bool,
    view_remaining: u8,
    show_settings: bool,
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
    Repeated,
}

pub enum Action {
    Wait,
    SkipSplash,
    Hide,
    Restore(TrayOpen),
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
        let flag = |name| args.iter().any(|arg| arg == name);
        let restore = match args
            .iter()
            .position(|arg| arg == "--diagnostics-restore")
            .map(|index| args.get(index + 1).and_then(|value| value.to_str()))
        {
            None | Some(Some("icon")) => Some(TrayOpen::Icon),
            Some(Some("menu")) => Some(TrayOpen::Menu),
            Some(Some("ipc")) => None,
            _ => {
                return Err(io::Error::other(
                    "Expected icon, menu or ipc for diagnostics restore",
                ));
            }
        };
        let capture_source = if flag("--diagnostics-capture-restore") {
            match restore {
                Some(TrayOpen::Icon) => OpeningSource::TrayIcon,
                Some(TrayOpen::Menu) => OpeningSource::TrayMenu,
                None => OpeningSource::Executable,
            }
        } else {
            OpeningSource::ColdLaunch
        };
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
        let view = args
            .iter()
            .position(|arg| arg == "--diagnostics-view")
            .map(|index| args.get(index + 1).and_then(|value| value.to_str()));
        let show_settings = match view {
            None | Some(Some("home")) => false,
            Some(Some("settings")) => true,
            _ => {
                return Err(io::Error::other(
                    "Expected home or settings for diagnostics view",
                ));
            }
        };
        let view_remaining = if view.is_some() && capture.is_some() {
            3
        } else {
            0
        };
        Ok(Some(Self {
            log,
            deadline: since + Duration::from_millis(if skip { 340 } else { 2800 }),
            phase: if skip { Phase::Skip } else { Phase::Startup },
            since,
            prior: Stats::default(),
            capture,
            capture_source,
            restore,
            fast_cycle: flag("--diagnostics-fast-cycle"),
            minimize: flag("--diagnostics-minimize"),
            compact: flag("--diagnostics-compact"),
            view_remaining,
            show_settings,
            native_events: BTreeMap::new(),
        }))
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    pub fn is_capturing(&self, source: OpeningSource) -> bool {
        self.capture.is_some() && self.view_remaining == 0 && self.capture_source == source
    }

    pub fn capture_view_now(&self) -> bool {
        self.view_remaining == 1
    }

    pub fn view_presented(&mut self) -> bool {
        self.view_remaining = self.view_remaining.saturating_sub(1);
        self.view_remaining > 0
    }

    pub fn show_settings(&self) -> bool {
        self.show_settings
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

    pub fn open_requested(
        &mut self,
        opening: Opening,
        needs_show: bool,
        system_animation: Option<bool>,
        animate: bool,
    ) {
        let _ = writeln!(
            self.log,
            "opening={:?} event=request age_us={} needs_show={needs_show} windows_animations={system_animation:?} animate={animate}",
            opening.source,
            opening.requested_at.elapsed().as_micros(),
        );
    }

    pub fn first_present(&mut self, opening: Opening, presented_at: Instant, splash: bool) {
        let _ = writeln!(
            self.log,
            "opening={:?} event=first_present age_us={} splash={splash}",
            opening.source,
            presented_at
                .duration_since(opening.requested_at)
                .as_micros(),
        );
    }

    pub fn splash(&mut self, source: OpeningSource, event: &str, visible: Duration) {
        let _ = writeln!(
            self.log,
            "splash={:?} source={source:?} event={event} visible_ms={}",
            source.kind(),
            visible.as_millis(),
        );
    }

    pub fn failure(&mut self, error: impl std::fmt::Display) {
        let _ = writeln!(self.log, "diagnostics_error={error}");
    }

    pub fn window_bounds(&mut self, window: &winit::window::Window) {
        if let Ok(position) = window.outer_position() {
            let size = window.outer_size();
            let _ = writeln!(
                self.log,
                "window x={} y={} width={} height={} scale={}",
                position.x,
                position.y,
                size.width,
                size.height,
                window.scale_factor(),
            );
        }
    }

    pub fn compact(&self) -> bool {
        self.compact
    }

    pub fn minimize(&self) -> bool {
        self.minimize
    }

    pub fn native_event(&mut self, event: &'static str) {
        *self.native_events.entry(event).or_default() += 1;
    }

    pub fn advance(
        &mut self,
        stats: Stats,
        visible: Option<bool>,
        minimized: Option<bool>,
        causes: &[egui::RepaintCause],
    ) -> io::Result<Action> {
        let now = Instant::now();
        let idle_ms = if self.fast_cycle { 750 } else { 6000 };
        let repeat = || self.restore.map_or(Action::Wait, Action::Restore);
        let (phase, next, millis, action) = match self.phase {
            Phase::Skip => ("skip_request", Phase::Startup, 2000, Action::SkipSplash),
            Phase::Startup => ("startup", Phase::Visible, idle_ms, Action::Wait),
            Phase::Visible => ("visible_idle", Phase::Hidden, idle_ms, Action::Hide),
            Phase::Hidden => ("hidden", Phase::Restored, 3000, repeat()),
            Phase::Restored => ("restored", Phase::Repeated, 650, repeat()),
            Phase::Repeated => ("repeated", Phase::Repeated, 0, Action::Exit),
        };
        writeln!(
            self.log,
            "phase={phase} visible={visible:?} minimized={minimized:?} elapsed_ms={} frames={} raster_us={} present_us={} launch_splashes={} tray_splashes={} egui_requests={} native_requests={} native_events={:?} last_repaint_causes={causes:?}",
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
        self.deadline = now + Duration::from_millis(millis);
        Ok(action)
    }
}
