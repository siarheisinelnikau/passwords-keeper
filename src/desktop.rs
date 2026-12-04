mod intro_capture;
mod lifecycle_probe;
mod window_placement;

use crate::{
    instance::Primary,
    ui::{
        App, Effect, Event, SPLASH_DISMISS, SPLASH_DURATION, Splash, SplashMoment,
        appearance::ICON_RGBA,
    },
};
use egui_software_backend::{BufferMutRef, ColorFieldOrder, EguiSoftwareRender};
use lifecycle_probe::{Action, Probe, Stats};
use passwords_keeper::{
    native::{Monitor, SystemEvent, TrayOpen, WindowsClipboard, client_animations_enabled},
    service,
    settings::Settings,
    updates,
};
use std::{
    num::NonZeroU32,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use window_placement::WindowPlacement;
use winit::{
    application::ApplicationHandler,
    event::WindowEvent,
    event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy},
    window::{Window, WindowId},
};

// Frame-paced motion gives the software renderer time to return to the event loop.
const SPLASH_FRAME_INTERVAL: Duration = Duration::from_millis(16);
// The intro's clock starts after this many frames in a row arrive this close together, or after
// the limit at the latest.
const SETTLE_FRAMES: u32 = 3;
const SETTLE_GAP: Duration = Duration::from_millis(45);
const SETTLE_LIMIT: Duration = Duration::from_millis(350);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpeningSource {
    ColdLaunch,
    Executable,
    TrayIcon,
    TrayMenu,
}

impl OpeningSource {
    fn kind(self) -> Splash {
        match self {
            Self::ColdLaunch | Self::Executable => Splash::Launch,
            Self::TrayIcon | Self::TrayMenu => Splash::Tray,
        }
    }

    fn splash_enabled(self, prefs: &Settings, system_animation: bool) -> bool {
        let enabled = match self.kind() {
            Splash::Launch => prefs.show_splash_on_launch,
            Splash::Tray => prefs.show_splash_from_tray,
        };
        enabled && !prefs.reduced_motion && system_animation
    }
}

#[derive(Clone, Copy)]
struct Opening {
    source: OpeningSource,
    requested_at: Instant,
}

impl Opening {
    fn new(source: OpeningSource, requested_at: Instant) -> Self {
        Self {
            source,
            requested_at,
        }
    }

    fn from_event(event: &Event) -> Option<Self> {
        let (source, at) = match *event {
            Event::Activate(at) => (OpeningSource::Executable, at),
            Event::System(SystemEvent::Open(TrayOpen::Icon, at)) => (OpeningSource::TrayIcon, at),
            Event::System(SystemEvent::Open(TrayOpen::Menu, at)) => (OpeningSource::TrayMenu, at),
            _ => return None,
        };
        Some(Self::new(source, at))
    }
}

struct Intro {
    source: OpeningSource,
    /// The first frame of the intro reached the window at this time.
    first_presented: Option<Instant>,
    last_presented: Option<Instant>,
    steady_frames: u32,
    /// The intro's clock runs from this time, once the window shows frames steadily.
    started: Option<Instant>,
    /// A click, a key or a tap asked to end the intro at this time.
    dismissed_at: Option<Instant>,
    redraw_at: Option<Instant>,
    revealed: bool,
}

#[derive(Default)]
struct WindowChanges {
    size: Option<winit::dpi::PhysicalSize<u32>>,
    position: Option<winit::dpi::PhysicalPosition<i32>>,
    cursor: Option<winit::dpi::PhysicalPosition<f64>>,
}

impl WindowChanges {
    fn changed(&mut self, event: &WindowEvent) -> bool {
        match event {
            WindowEvent::Resized(size) => self.size.replace(*size) != Some(*size),
            WindowEvent::Moved(position) => self.position.replace(*position) != Some(*position),
            WindowEvent::CursorMoved { position, .. } => {
                self.cursor.replace(*position) != Some(*position)
            }
            WindowEvent::CursorEntered { .. }
            | WindowEvent::CursorLeft { .. }
            | WindowEvent::ScaleFactorChanged { .. } => {
                self.cursor = None;
                true
            }
            _ => true,
        }
    }
}

impl Intro {
    fn new(source: OpeningSource) -> Self {
        Self {
            source,
            first_presented: None,
            last_presented: None,
            steady_frames: 0,
            started: None,
            dismissed_at: None,
            redraw_at: None,
            revealed: false,
        }
    }

    /// Notes a presented frame. The clock starts once frames arrive steadily, so that a window
    /// that is still opening does not swallow the start of the intro.
    fn presented(&mut self, at: Instant) {
        let first = *self.first_presented.get_or_insert(at);
        if self.started.is_none() {
            let steady = self
                .last_presented
                .is_some_and(|last| at.saturating_duration_since(last) <= SETTLE_GAP);
            self.steady_frames = if steady { self.steady_frames + 1 } else { 0 };
            if self.steady_frames >= SETTLE_FRAMES
                || at.saturating_duration_since(first) >= SETTLE_LIMIT
            {
                self.started = Some(at);
            }
        }
        self.last_presented = Some(at);
    }

    /// The point of the intro by the wall clock, so a late paint skips frames instead of
    /// stretching it.
    fn moment(&self, now: Instant) -> SplashMoment {
        SplashMoment::new(
            self.started
                .map_or(Duration::ZERO, |start| now.saturating_duration_since(start)),
            self.dismissed_at
                .map(|at| now.saturating_duration_since(at)),
        )
    }

    /// When the intro will have played out, in full or through the ending a dismissal started.
    fn end(&self) -> Option<Instant> {
        let full = self.started.map(|start| start + SPLASH_DURATION);
        let ending = self.dismissed_at.map(|at| at + SPLASH_DISMISS);
        match (full, ending) {
            (Some(full), Some(ending)) => Some(full.min(ending)),
            (full, ending) => full.or(ending),
        }
    }

    fn handoff(self) -> Option<(OpeningSource, Instant, &'static str)> {
        let reason = if self.dismissed_at.is_some() {
            "skip"
        } else {
            "complete"
        };
        self.first_presented
            .map(|first| (self.source, first, reason))
    }
}

pub fn run(
    primary: &Primary,
    settings: &Path,
    start_in_tray: bool,
    launched_at: Instant,
) -> Result<(), Box<dyn std::error::Error>> {
    let probe = Probe::from_args()?;
    let event_loop = EventLoop::<Event>::with_user_event().build()?;
    let proxy = event_loop.create_proxy();
    let activation_proxy = proxy.clone();
    let _activation = primary.listen(move || {
        let _ = activation_proxy.send_event(Event::Activate(Instant::now()));
    })?;
    let response_proxy = proxy.clone();
    let worker = service::spawn(move |response| {
        let _ = response_proxy.send_event(Event::Worker(response));
    });
    let prefs = Settings::load(settings);
    let mut app = App::new(worker.sender.clone(), prefs);
    let manage_placement = !probe.as_ref().is_some_and(Probe::compact);
    app.visible = !start_in_tray;
    if probe.as_ref().is_some_and(Probe::show_settings) {
        app.show_settings_for_capture();
    }
    let context = egui::Context::default();
    let wake_proxy = proxy.clone();
    context.set_request_repaint_callback(move |info| {
        let _ = wake_proxy.send_event(Event::Repaint(Instant::now() + info.delay));
    });
    let prefs_proxy = proxy.clone();
    let preferences = crate::preferences_worker::PreferencesWorker::start(move || {
        let _ = prefs_proxy.send_event(Event::PreferencesSaved(false));
    });
    let mut host = Desktop {
        surface: None,
        state: None,
        window: None,
        buffer_context: None,
        renderer: EguiSoftwareRender::new(ColorFieldOrder::Bgra),
        window_changes: WindowChanges::default(),
        placement: WindowPlacement::load(settings),
        manage_placement,
        ctx: context,
        app,
        proxy,
        monitor: None,
        worker: Some(worker),
        clipboard_worker: None,
        preferences,
        splash: None,
        splash_handoff: None,
        opening: None,
        probe,
        repaint: None,
        occluded: false,
        frames: 0,
        launch_splashes: 0,
        tray_splashes: 0,
        egui_requests: 0,
        native_requests: 0,
        raster_time: Duration::ZERO,
        present_time: Duration::ZERO,
        diagnostics: std::env::args().any(|a| a == "--diagnostics"),
        modifiers: Default::default(),
        pending_paste: None,
    };
    if !start_in_tray {
        host.begin_opening(Opening::new(OpeningSource::ColdLaunch, launched_at), true);
    }
    event_loop.run_app(&mut host)?;
    Ok(())
}
struct Desktop {
    // Surface and input state must drop before the native window.
    surface: Option<softbuffer::Surface<Arc<Window>, Arc<Window>>>,
    state: Option<egui_winit::State>,
    window: Option<Arc<Window>>,
    buffer_context: Option<softbuffer::Context<Arc<Window>>>,
    renderer: EguiSoftwareRender,
    window_changes: WindowChanges,
    placement: WindowPlacement,
    manage_placement: bool,
    ctx: egui::Context,
    app: App,
    proxy: EventLoopProxy<Event>,
    monitor: Option<Monitor>,
    repaint: Option<Instant>,
    occluded: bool,
    worker: Option<service::VaultWorker>,
    clipboard_worker: Option<service::ClipboardWorker>,
    preferences: crate::preferences_worker::PreferencesWorker,
    splash: Option<Intro>,
    splash_handoff: Option<(OpeningSource, Instant, &'static str)>,
    opening: Option<Opening>,
    probe: Option<Probe>,
    frames: u64,
    launch_splashes: u64,
    tray_splashes: u64,
    egui_requests: u64,
    native_requests: u64,
    raster_time: Duration,
    present_time: Duration,
    diagnostics: bool,
    modifiers: winit::keyboard::ModifiersState,
    pending_paste: Option<(u64, passwords_keeper::security::Secret)>,
}
impl Desktop {
    fn save_placement(&mut self) {
        if !self.manage_placement {
            return;
        }
        if let Some(window) = &self.window {
            self.placement.observe(window);
        }
        if let Err(error) = self.placement.save()
            && let Some(probe) = &mut self.probe
        {
            probe.failure(error);
        }
    }

    fn begin_opening(&mut self, opening: Opening, needs_show: bool) {
        let system_animation = needs_show.then(client_animations_enabled).flatten();
        let animate = needs_show
            && opening
                .source
                .splash_enabled(&self.app.prefs, system_animation.unwrap_or(true));
        if let Some(probe) = &mut self.probe {
            probe.open_requested(opening, needs_show, system_animation, animate);
            if needs_show {
                self.opening = Some(opening);
            }
        }
        if needs_show {
            self.splash = animate.then(|| Intro::new(opening.source));
            self.splash_handoff = None;
        }
    }

    fn start_monitor(&self) -> std::io::Result<()> {
        let proxy = self.proxy.clone();
        let system_proxy = proxy.clone();
        let language = self.app.prefs.language;
        std::thread::Builder::new()
            .name("desktop-startup".into())
            .spawn(move || {
                let result = Monitor::start(language, move |action| {
                    let _ = system_proxy.send_event(Event::System(action));
                });
                let _ = proxy.send_event(Event::Initialized(result));
            })?;
        Ok(())
    }

    fn install_monitor(&mut self, monitor: Monitor) {
        monitor.set_language(self.app.prefs.language);
        let proxy = self.proxy.clone();
        let paste_proxy = self.proxy.clone();
        let clipboard_worker = service::spawn_clipboard(
            WindowsClipboard::new(monitor.hwnd),
            move || {
                let _ = proxy.send_event(Event::ClipboardError);
            },
            move |epoch, text| {
                let _ = paste_proxy.send_event(Event::Paste(
                    epoch,
                    passwords_keeper::security::Secret((*text).clone()),
                ));
            },
        );
        self.app.clipboard = Some(clipboard_worker.sender.clone());
        self.clipboard_worker = Some(clipboard_worker);
        self.monitor = Some(monitor);
    }

    /// Runs the ending of a visible intro at once; an intro that has not been seen yet is dropped.
    fn dismiss_splash(&mut self) {
        match &mut self.splash {
            Some(intro) if intro.first_presented.is_some() => {
                intro.dismissed_at.get_or_insert_with(Instant::now);
            }
            _ => {
                self.splash = None;
                self.splash_handoff = None;
            }
        }
    }

    fn redraw(&self) {
        if self.app.visible
            && !self.occluded
            && let Some(window) = &self.window
            && window.is_minimized() != Some(true)
        {
            window.request_redraw();
        }
    }
    fn effects(&mut self, event_loop: &ActiveEventLoop) {
        for effect in std::mem::take(&mut self.app.effects) {
            let proxy = self.proxy.clone();
            match effect {
                Effect::Choose(create) => {
                    std::thread::spawn(move || {
                        let dialog = rfd::FileDialog::new().add_filter("KeePass KDBX", &["kdbx"]);
                        let path = if create {
                            dialog.set_file_name("Vault.kdbx").save_file()
                        } else {
                            dialog.pick_file()
                        };
                        let _ = proxy.send_event(Event::Chosen(path, create));
                    });
                }
                Effect::Export => {
                    std::thread::spawn(move || {
                        let path = rfd::FileDialog::new()
                            .add_filter("KeePass KDBX", &["kdbx"])
                            .set_file_name("Vault-copy.kdbx")
                            .save_file();
                        let _ = proxy.send_event(Event::ExportChosen(path));
                    });
                }
                Effect::KeyFile {
                    create,
                    target,
                    epoch,
                } => {
                    std::thread::spawn(move || {
                        let dialog = rfd::FileDialog::new();
                        let path = if create {
                            dialog
                                .add_filter("KeePass key file", &["keyx"])
                                .set_file_name("Vault.keyx")
                                .save_file()
                        } else {
                            dialog.pick_file()
                        };
                        let result = match path {
                            Some(path) if create => {
                                passwords_keeper::keyfile::generate(&path).map(|()| Some(path))
                            }
                            path => Ok(path),
                        };
                        let _ = proxy.send_event(Event::KeyFileChosen {
                            result,
                            target,
                            epoch,
                        });
                    });
                }
                Effect::Attachment { entry, name, epoch } => {
                    std::thread::spawn(move || {
                        let dialog = rfd::FileDialog::new();
                        let path = if let Some(name) = &name {
                            dialog.set_file_name(name).save_file()
                        } else {
                            dialog.pick_file()
                        };
                        let _ = proxy.send_event(Event::AttachmentChosen {
                            path,
                            entry,
                            name,
                            epoch,
                        });
                    });
                }
                Effect::CheckUpdates(startup) => {
                    std::thread::spawn(move || {
                        let result = updates::check();
                        let _ = proxy.send_event(Event::UpdateChecked(result, startup));
                    });
                }
                Effect::Download(update) => {
                    std::thread::spawn(move || {
                        let progress_proxy = proxy.clone();
                        let result = updates::download(&update, move |progress| {
                            let _ = progress_proxy.send_event(Event::Progress(progress));
                        });
                        let _ = proxy.send_event(Event::Downloaded(result));
                    });
                }
                Effect::SavePreferences(prefs) => {
                    if let Some(monitor) = &self.monitor {
                        monitor.set_language(prefs.language);
                    }
                    self.preferences.save(prefs);
                }
                Effect::Hide => {
                    self.save_placement();
                    self.app.visible = false;
                    self.splash = None;
                    self.splash_handoff = None;
                    self.opening = None;
                    self.repaint = None;
                    self.window_changes.cursor = None;
                    if let Some(window) = &self.window {
                        window.set_visible(false);
                    }
                }
                Effect::Install(stage) => {
                    std::thread::spawn(move || {
                        let result = updates::start_install(&stage).is_ok();
                        if result {
                            std::mem::forget(stage);
                        }
                        let _ = proxy.send_event(Event::InstallFinished(result));
                    });
                }
            }
        }
        if self.app.close_requested {
            event_loop.exit();
        }
    }
    fn frame(&mut self, event_loop: &ActiveEventLoop) -> Result<(), Box<dyn std::error::Error>> {
        let Some(window) = &self.window else {
            return Ok(());
        };
        let size = window.inner_size();
        if !self.app.visible
            || self.occluded
            || window.is_minimized() == Some(true)
            || size.width == 0
            || size.height == 0
        {
            return Ok(());
        }
        let Some(state) = self.state.as_mut() else {
            return Ok(());
        };
        let mut input = state.take_egui_input(window);
        if let Some((epoch, mut secret)) = self.pending_paste.take()
            && epoch == self.app.privacy_epoch
        {
            input
                .events
                .push(egui::Event::Paste(std::mem::take(&mut secret.0)));
        }
        let now = Instant::now();
        let splash = self
            .splash
            .as_ref()
            .map(|intro| (intro.source, intro.moment(now)));
        let splash = match splash {
            Some((_, moment)) if moment.finished() => {
                self.splash_handoff = self.splash.take().and_then(Intro::handoff);
                None
            }
            frame => frame,
        };
        if splash.is_some() {
            // The intro handles input dismissal at the window boundary. Keep hover
            // and wheel events from scheduling more passes on the covered UI.
            input.events.clear();
        }
        let mut output = self.ctx.run(input, |ctx| {
            if let Some((_, moment)) = splash {
                self.app.show_splash(ctx, moment);
            } else {
                self.app.show(ctx);
            }
        });
        let mut commands = Vec::new();
        for command in std::mem::take(&mut output.platform_output.commands) {
            if let egui::OutputCommand::CopyText(text) = command {
                if let Some(clipboard) = &self.app.clipboard {
                    let _ = clipboard.send(service::ClipboardCommand::Copy(
                        zeroize::Zeroizing::new(text),
                        Duration::from_secs(self.app.prefs.clipboard_seconds as u64),
                    ));
                }
            } else {
                commands.push(command);
            }
        }
        output.platform_output.commands = commands;
        state.handle_platform_output(window, output.platform_output);
        let primitives = self.ctx.tessellate(output.shapes, output.pixels_per_point);
        let surface = self
            .surface
            .as_mut()
            .ok_or("Software surface unavailable")?;
        surface.resize(
            NonZeroU32::new(size.width).ok_or("Zero width")?,
            NonZeroU32::new(size.height).ok_or("Zero height")?,
        )?;
        let mut buffer = surface.buffer_mut()?;
        let start = Instant::now();
        let pixels: &mut [[u8; 4]] = bytemuck::cast_slice_mut(&mut buffer);
        self.renderer.render(
            &mut BufferMutRef::new(pixels, size.width as usize, size.height as usize),
            &primitives,
            &output.textures_delta,
            output.pixels_per_point,
        );
        let capture_intro = splash
            .map(|(source, _)| source)
            .or(self.splash_handoff.map(|(source, _, _)| source))
            .is_some_and(|source| {
                self.probe
                    .as_ref()
                    .is_some_and(|probe| probe.is_capturing(source))
            });
        let capture_view =
            splash.is_none() && self.probe.as_ref().is_some_and(Probe::capture_view_now);
        let capture =
            (capture_intro || capture_view).then(|| bytemuck::cast_slice(pixels).to_vec());
        self.raster_time += start.elapsed();
        let present = Instant::now();
        buffer.present()?;
        self.present_time += present.elapsed();
        self.frames += 1;
        let presented_at = Instant::now();
        if let Some(opening) = self.opening.take()
            && let Some(probe) = &mut self.probe
        {
            probe.first_present(opening, presented_at, splash.is_some());
        }
        if let Some(pixels) = capture
            && let Some(probe) = &mut self.probe
        {
            probe.capture(presented_at, size, pixels, splash.is_none())?;
        }
        if splash.is_none() && self.probe.as_mut().is_some_and(Probe::view_presented) {
            self.redraw();
        }
        if let Some((source, moment)) = splash
            && let Some(intro) = &mut self.splash
        {
            if intro.first_presented.is_none() {
                match source.kind() {
                    Splash::Launch => self.launch_splashes += 1,
                    Splash::Tray => self.tray_splashes += 1,
                }
                if let Some(probe) = &mut self.probe {
                    probe.splash(source, "first", Duration::ZERO);
                }
            }
            intro.presented(presented_at);
            let first = intro.first_presented.unwrap_or(presented_at);
            if moment.reveals() && !intro.revealed {
                intro.revealed = true;
                if let Some(probe) = &mut self.probe {
                    probe.splash(source, "reveal", presented_at.duration_since(first));
                }
            }
            // Pace frames from the start of this one, so a slow frame is followed at once.
            let next = now + SPLASH_FRAME_INTERVAL;
            intro.redraw_at = Some(intro.end().map_or(next, |end| next.min(end)));
        } else if let Some((source, start, reason)) = self.splash_handoff.take()
            && let Some(probe) = &mut self.probe
        {
            probe.splash(source, reason, presented_at.duration_since(start));
        }
        if let Some(root) = output.viewport_output.get(&egui::ViewportId::ROOT)
            && root.repaint_delay < Duration::from_secs(3600)
        {
            self.repaint = Some(Instant::now() + root.repaint_delay);
        }
        self.effects(event_loop);
        Ok(())
    }
}
impl ApplicationHandler<Event> for Desktop {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.window.is_some() {
            return;
        }
        let icon = winit::window::Icon::from_rgba(ICON_RGBA.to_vec(), 64, 64).ok();
        let compact = self.probe.as_ref().is_some_and(Probe::compact);
        let size = if compact { (980., 640.) } else { (1160., 780.) };
        let attributes = Window::default_attributes()
            .with_title("Passwords Keeper")
            .with_visible(false)
            .with_inner_size(winit::dpi::LogicalSize::new(size.0, size.1))
            .with_window_icon(icon);
        let setup = (|| -> Result<(), Box<dyn std::error::Error>> {
            let window = Arc::new(event_loop.create_window(attributes)?);
            if self.manage_placement {
                self.placement.restore(&window);
            }
            let buffer_context = softbuffer::Context::new(window.clone())?;
            let surface = softbuffer::Surface::new(&buffer_context, window.clone())?;
            self.state = Some(egui_winit::State::new(
                self.ctx.clone(),
                egui::ViewportId::ROOT,
                window.as_ref(),
                Some(window.scale_factor() as f32),
                window.theme(),
                None,
            ));
            self.surface = Some(surface);
            self.buffer_context = Some(buffer_context);
            if self.app.visible {
                window.set_visible(true);
            }
            self.window = Some(window);
            self.start_monitor()?;
            self.frame(event_loop)
        })();
        if let Err(error) = setup {
            passwords_keeper::native::error_dialog(&format!(
                "The desktop could not be initialized: {error}"
            ));
            event_loop.exit();
            return;
        }
        if self.diagnostics {
            eprintln!(
                "renderer=egui_software_backend; presentation=softbuffer/Win32; scheduling=event-driven"
            );
        }
    }
    fn user_event(&mut self, event_loop: &ActiveEventLoop, event: Event) {
        if let Event::Initialized(result) = event {
            match result {
                Ok(monitor) => self.install_monitor(monitor),
                Err(error) => {
                    passwords_keeper::native::error_dialog(&format!(
                        "The desktop could not be initialized: {error}"
                    ));
                    event_loop.exit();
                }
            }
            self.effects(event_loop);
            return;
        }
        if let Event::Paste(epoch, secret) = event {
            if epoch == self.app.privacy_epoch && self.app.visible {
                self.pending_paste = Some((epoch, secret));
                self.redraw();
            }
            return;
        }
        if let Event::Repaint(when) = event {
            if self.app.visible && !self.occluded {
                self.egui_requests += 1;
                self.repaint = Some(self.repaint.map_or(when, |old| old.min(when)));
            }
            return;
        }
        let opening = Opening::from_event(&event);
        let mut needs_show = false;
        if let Some(opening) = opening {
            needs_show = !self.app.visible
                || self
                    .window
                    .as_ref()
                    .is_some_and(|window| window.is_minimized() == Some(true));
            self.begin_opening(opening, needs_show);
        }
        self.app.event(event, &self.ctx);
        if opening.is_some() {
            self.occluded = false;
            if let Some(window) = &self.window {
                if needs_show {
                    if window.is_minimized() == Some(true) {
                        window.set_minimized(false);
                    }
                    if self.manage_placement {
                        self.placement.restore(window);
                    }
                    window.set_visible(true);
                }
                window.focus_window();
            }
        }
        self.effects(event_loop);
        self.redraw();
    }
    fn window_event(
        &mut self,
        event_loop: &ActiveEventLoop,
        _window_id: WindowId,
        event: WindowEvent,
    ) {
        if self.splash.is_some() {
            if dismisses_splash(&event) {
                self.dismiss_splash();
                self.redraw();
                return;
            }
            if matches!(
                event,
                WindowEvent::CursorMoved { .. } | WindowEvent::MouseWheel { .. }
            ) {
                return;
            }
        }
        if !self.window_changes.changed(&event) {
            return;
        }
        match &event {
            WindowEvent::Moved(_) | WindowEvent::Resized(_) => {
                if let Some(window) = &self.window {
                    self.placement.observe(window);
                }
            }
            WindowEvent::ModifiersChanged(modifiers) => self.modifiers = modifiers.state(),
            WindowEvent::KeyboardInput { event, .. }
                if event.state.is_pressed()
                    && self.modifiers.control_key()
                    && !self.modifiers.alt_key()
                    && matches!(&event.logical_key,winit::keyboard::Key::Character(key) if key.eq_ignore_ascii_case("v")) =>
            {
                self.app.activity();
                if let Some(clipboard) = &self.app.clipboard {
                    let _ = clipboard.send(service::ClipboardCommand::Read(self.app.privacy_epoch));
                }
                return;
            }
            WindowEvent::CloseRequested => {
                self.app.ask_quit();
                self.effects(event_loop);
                self.redraw();
                return;
            }
            WindowEvent::Occluded(value) => {
                self.occluded = *value;
                if *value {
                    self.repaint = None;
                    if self
                        .splash
                        .as_ref()
                        .is_some_and(|intro| intro.first_presented.is_some())
                    {
                        self.splash = None;
                        self.splash_handoff = None;
                    }
                } else {
                    self.redraw();
                }
            }
            WindowEvent::KeyboardInput { .. }
            | WindowEvent::MouseInput { .. }
            | WindowEvent::MouseWheel { .. }
            | WindowEvent::CursorMoved { .. }
            | WindowEvent::Touch(_) => self.app.activity(),
            _ => {}
        }
        if matches!(event, WindowEvent::RedrawRequested) {
            self.repaint = None;
            if let Err(error) = self.frame(event_loop) {
                passwords_keeper::native::error_dialog(&format!(
                    "Software rendering failed: {error}"
                ));
                event_loop.exit();
            }
            return;
        }
        if let (Some(state), Some(window)) = (&mut self.state, &self.window) {
            let response = state.on_window_event(window, &event);
            if response.repaint {
                if let Some(probe) = &mut self.probe {
                    probe.native_event(egui_winit::short_window_event_description(&event));
                }
                self.native_requests += 1;
                self.redraw();
            }
        }
    }
    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        if let Some(probe) = &mut self.probe
            && Instant::now() >= probe.deadline()
        {
            let stats = Stats {
                frames: self.frames,
                launch_splashes: self.launch_splashes,
                tray_splashes: self.tray_splashes,
                egui_requests: self.egui_requests,
                native_requests: self.native_requests,
                raster: self.raster_time,
                present: self.present_time,
            };
            let visible = self.window.as_ref().and_then(|window| window.is_visible());
            let minimized = self
                .window
                .as_ref()
                .and_then(|window| window.is_minimized());
            if let Some(window) = &self.window {
                probe.window_bounds(window);
            }
            match probe.advance(stats, visible, minimized, &self.ctx.repaint_causes()) {
                Ok(Action::Wait) => {}
                Ok(Action::SkipSplash) => {
                    if let Some(id) = self.window.as_ref().map(|window| window.id()) {
                        self.window_event(
                            event_loop,
                            id,
                            WindowEvent::MouseInput {
                                device_id: winit::event::DeviceId::dummy(),
                                state: winit::event::ElementState::Pressed,
                                button: winit::event::MouseButton::Left,
                            },
                        );
                    }
                }
                Ok(Action::Hide) => {
                    if probe.minimize()
                        && let Some(window) = &self.window
                    {
                        self.repaint = None;
                        window.set_minimized(true);
                    } else {
                        self.app.effects.push(Effect::Hide);
                        self.effects(event_loop);
                    }
                }
                Ok(Action::Restore(source)) => {
                    if let Some(monitor) = &self.monitor {
                        if let Err(error) = monitor.diagnose_open(source) {
                            probe.failure(&error);
                        }
                    } else {
                        probe.failure("Tray monitor is unavailable");
                    }
                }
                Ok(Action::Exit) | Err(_) => {
                    self.save_placement();
                    self.probe = None;
                    event_loop.exit();
                    return;
                }
            }
        }
        if self.app.timers(&self.ctx) {
            self.effects(event_loop);
            self.redraw();
        }
        if let Some(intro) = &mut self.splash
            && intro.redraw_at.is_some_and(|when| Instant::now() >= when)
        {
            intro.redraw_at = None;
            self.redraw();
        }
        if self.repaint.is_some_and(|when| Instant::now() >= when) {
            self.repaint = None;
            self.redraw();
        }
        let redraw = if self.app.visible && !self.occluded {
            self.repaint
        } else {
            None
        };
        if let Some(deadline) = [
            self.app.deadline(),
            redraw,
            self.splash.as_ref().and_then(|intro| intro.redraw_at),
            self.probe.as_ref().map(Probe::deadline),
        ]
        .into_iter()
        .flatten()
        .min()
        {
            event_loop.set_control_flow(ControlFlow::WaitUntil(deadline));
        } else {
            event_loop.set_control_flow(ControlFlow::Wait);
        }
    }
    fn exiting(&mut self, _: &ActiveEventLoop) {
        self.save_placement();
        self.app.clipboard = None;
        self.clipboard_worker = None;
        self.worker = None;
        self.monitor = None;
        if self.diagnostics {
            eprintln!(
                "frames={}; raster_ms={}; present_ms={}",
                self.frames,
                self.raster_time.as_millis(),
                self.present_time.as_millis()
            );
        }
    }
}

fn dismisses_splash(event: &WindowEvent) -> bool {
    match event {
        WindowEvent::KeyboardInput { event, .. } => event.state.is_pressed() && !event.repeat,
        WindowEvent::MouseInput { state, .. } => state.is_pressed(),
        WindowEvent::Touch(touch) => touch.phase == winit::event::TouchPhase::Started,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use winit::dpi::PhysicalSize;

    #[test]
    fn opening_sources_use_independent_preferences_and_respect_reduced_motion() {
        for launch in [false, true] {
            for tray in [false, true] {
                for (source, enabled) in [
                    (OpeningSource::ColdLaunch, launch),
                    (OpeningSource::Executable, launch),
                    (OpeningSource::TrayIcon, tray),
                    (OpeningSource::TrayMenu, tray),
                ] {
                    let mut prefs = Settings {
                        show_splash_on_launch: launch,
                        show_splash_from_tray: tray,
                        ..Settings::default()
                    };
                    assert_eq!(source.splash_enabled(&prefs, true), enabled);
                    assert!(!source.splash_enabled(&prefs, false));
                    prefs.reduced_motion = true;
                    assert!(!source.splash_enabled(&prefs, true));
                }
            }
        }
    }
    #[test]
    fn the_clock_starts_once_frames_arrive_steadily() {
        let shown = Instant::now();
        let ms = |millis| shown + Duration::from_millis(millis);
        let mut steady = Intro::new(OpeningSource::ColdLaunch);
        for millis in [0, 120, 136, 152, 168] {
            assert!(steady.started.is_none());
            steady.presented(ms(millis));
        }
        assert_eq!(steady.started, Some(ms(168)));
        assert_eq!(
            steady.moment(ms(168)),
            SplashMoment::new(Duration::ZERO, None)
        );
        let mut slow = Intro::new(OpeningSource::ColdLaunch);
        for millis in [0, 100, 200, 300] {
            slow.presented(ms(millis));
        }
        assert!(slow.started.is_none());
        slow.presented(ms(400));
        assert_eq!(slow.started, Some(ms(400)));
    }
    #[test]
    fn a_dismissal_runs_the_ending_from_the_wall_clock() {
        let first = Instant::now();
        let mut intro = Intro::new(OpeningSource::ColdLaunch);
        assert_eq!(
            intro.moment(first + SPLASH_DURATION),
            SplashMoment::new(Duration::ZERO, None)
        );
        assert_eq!(intro.end(), None);
        intro.first_presented = Some(first);
        intro.started = Some(first);
        assert_eq!(intro.end(), Some(first + SPLASH_DURATION));
        // A late paint jumps to the end rather than drawing the frames it missed.
        assert!(!intro.moment(first + Duration::from_millis(900)).finished());
        assert!(intro.moment(first + SPLASH_DURATION).finished());
        let at = first + Duration::from_millis(300);
        intro.dismissed_at = Some(at);
        assert_eq!(intro.end(), Some(at + SPLASH_DISMISS));
        assert!(intro.moment(at + SPLASH_DISMISS / 2).reveals());
        assert!(!intro.moment(at + SPLASH_DISMISS / 2).finished());
        assert!(intro.moment(at + SPLASH_DISMISS).finished());
        assert_eq!(intro.handoff().map(|(_, _, reason)| reason), Some("skip"));
    }
    #[test]
    fn unchanged_resize_messages_do_not_request_repaint() {
        let mut changes = WindowChanges::default();
        let size = WindowEvent::Resized(PhysicalSize::new(1160, 780));
        assert!(changes.changed(&size));
        assert!(!changes.changed(&size));
        assert!(changes.changed(&WindowEvent::Resized(PhysicalSize::new(980, 640))));
        assert!(changes.changed(&size));
    }
}
