pub(crate) mod appearance;
mod preferences;
mod session;
mod splash;
use appearance::{accent, accent_text, background, draw_mark, muted, surface};
use egui::{self, Color32, RichText, Vec2};
use passwords_keeper::{
    credentials::CredentialsInput,
    i18n,
    native::SystemEvent,
    security::{Generator, Secret},
    service::{Command, Response},
    settings::{Language, Settings},
    updates::{self, StagedUpdate, Update},
    vault::{Catalog, EntryDraft, search},
};
use session::error_key;
pub(crate) use splash::{
    DISMISS_DURATION as SPLASH_DISMISS, DURATION as SPLASH_DURATION, Moment as SplashMoment,
};
use std::{
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

pub enum Event {
    Initialized(std::io::Result<passwords_keeper::native::Monitor>),
    Activate(std::time::Instant),
    Repaint(Instant),
    Worker(Response),
    System(SystemEvent),
    Chosen(Option<PathBuf>, bool),
    ExportChosen(Option<PathBuf>),
    KeyFileChosen {
        result: passwords_keeper::error::Result<Option<PathBuf>>,
        target: KeyTarget,
        epoch: u64,
    },
    AttachmentChosen {
        path: Option<PathBuf>,
        entry: Uuid,
        name: Option<String>,
        epoch: u64,
    },
    UpdateChecked(Result<Option<Update>, updates::UpdateError>, bool),
    Progress(u8),
    Downloaded(Result<StagedUpdate, updates::UpdateError>),
    ClipboardError,
    PreferencesSaved(bool),
    InstallFinished(bool),
    Paste(u64, Secret),
}
#[derive(Clone, Copy, Debug)]
pub enum Splash {
    Launch,
    Tray,
}
#[derive(Clone, Copy)]
enum Next {
    Entry(Uuid),
    New,
    Home,
    Quit,
    Install,
}
#[derive(Clone)]
enum Prompt {
    Draft(Next),
    Delete(Uuid),
    RemoveAttachment(Uuid, String),
    Quit,
    LockedQuit,
}
#[derive(Clone, Copy, PartialEq)]
enum Screen {
    Home,
    Unlock,
    Workspace,
}
#[derive(Clone, Copy)]
pub enum KeyTarget {
    Unlock,
    Rekey,
}
struct KeyEditor {
    use_password: bool,
    password: Secret,
    confirmation: Secret,
    key_file: Option<PathBuf>,
}
impl Default for KeyEditor {
    fn default() -> Self {
        Self {
            use_password: true,
            password: Secret::default(),
            confirmation: Secret::default(),
            key_file: None,
        }
    }
}
pub enum Effect {
    Choose(bool),
    Export,
    KeyFile {
        create: bool,
        target: KeyTarget,
        epoch: u64,
    },
    Attachment {
        entry: Uuid,
        name: Option<String>,
        epoch: u64,
    },
    CheckUpdates(bool),
    Download(Update),
    SavePreferences(Settings),
    Hide,
    Install(StagedUpdate),
}
pub struct App {
    pub prefs: Settings,
    pub worker: mpsc::Sender<Command>,
    pub effects: Vec<Effect>,
    pub visible: bool,
    pub privacy_epoch: u64,
    screen: Screen,
    path: Option<PathBuf>,
    catalog: Catalog,
    selected_group: Option<Uuid>,
    draft: Option<EntryDraft>,
    draft_dirty: bool,
    master: Secret,
    confirmation: Secret,
    use_password: bool,
    key_file: Option<PathBuf>,
    key_editor: Option<KeyEditor>,
    pending_rekey: Option<(bool, Option<PathBuf>)>,
    new_vault: bool,
    query: String,
    settings_open: bool,
    licenses_open: bool,
    group_dialog: Option<Option<Uuid>>,
    group_name: String,
    prompt: Option<Prompt>,
    next: Option<Next>,
    busy: bool,
    locked_snapshot: bool,
    locked_unsaved: bool,
    locking: bool,
    lock_failed: bool,
    lock_after_open: bool,
    can_cancel: bool,
    notice: Option<(&'static str, Instant)>,
    error: Option<&'static str>,
    error_detail: Option<PathBuf>,
    reveal: bool,
    pub reveal_until: Option<Instant>,
    generator_open: bool,
    generator: Generator,
    generated: Secret,
    cancel: Arc<AtomicBool>,
    update: Option<Update>,
    update_status: Option<&'static str>,
    checking: bool,
    downloading: bool,
    progress: u8,
    staged: Option<StagedUpdate>,
    pub last_activity: Instant,
    pub close_requested: bool,
    pub clipboard: Option<mpsc::Sender<passwords_keeper::service::ClipboardCommand>>,
    /// The app is stepped back behind the intro's iris.
    content_scaled: bool,
}
impl App {
    pub fn new(worker: mpsc::Sender<Command>, prefs: Settings) -> Self {
        let mut result = Self {
            prefs,
            worker,
            effects: Vec::new(),
            visible: true,
            privacy_epoch: 0,
            screen: Screen::Home,
            path: None,
            catalog: Catalog::default(),
            selected_group: None,
            draft: None,
            draft_dirty: false,
            master: Secret::default(),
            confirmation: Secret::default(),
            use_password: true,
            key_file: None,
            key_editor: None,
            pending_rekey: None,
            new_vault: false,
            query: String::new(),
            settings_open: false,
            licenses_open: false,
            group_dialog: None,
            group_name: String::new(),
            prompt: None,
            next: None,
            busy: false,
            locked_snapshot: false,
            locked_unsaved: false,
            locking: false,
            lock_failed: false,
            lock_after_open: false,
            can_cancel: false,
            notice: None,
            error: None,
            error_detail: None,
            reveal: false,
            reveal_until: None,
            generator_open: false,
            generator: Generator::default(),
            generated: Secret::default(),
            cancel: Arc::new(AtomicBool::new(false)),
            update: None,
            update_status: None,
            checking: false,
            downloading: false,
            progress: 0,
            staged: None,
            last_activity: Instant::now(),
            close_requested: false,
            clipboard: None,
            content_scaled: false,
        };
        if result.prefs.startup_updates {
            result.checking = true;
            result.effects.push(Effect::CheckUpdates(true));
        }
        result
    }
    fn apply_style(&self, ctx: &egui::Context) {
        appearance::apply_style(ctx, self.prefs.dark, self.prefs.reduced_motion);
    }

    fn t(&self, key: &str) -> String {
        i18n::text(self.prefs.language, key).into()
    }

    pub fn show_settings_for_capture(&mut self) {
        self.settings_open = true;
    }
    pub fn show(&mut self, ctx: &egui::Context) {
        self.restore_content(ctx);
        self.apply_style(ctx);
        let language = self.prefs.language;
        let t = |key: &str| i18n::text(language, key).to_string();
        egui::TopBottomPanel::top("toolbar")
            .frame(
                egui::Frame::new()
                    .fill(surface(self.prefs.dark))
                    .inner_margin(egui::Margin::symmetric(24, 15)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let (rect, _) = ui.allocate_exact_size(Vec2::splat(28.), egui::Sense::hover());
                    draw_mark(ui, rect);
                    ui.label(RichText::new("Passwords Keeper").size(20.).strong());
                    if self.screen == Screen::Workspace {
                        ui.add_space(18.);
                        ui.label(
                            RichText::new(if self.catalog.dirty || self.draft_dirty {
                                t("dirty")
                            } else {
                                t("saved")
                            })
                            .small()
                            .color(muted(self.prefs.dark)),
                        );
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button(t("settings")).clicked() {
                            self.settings_open = !self.settings_open;
                        }
                        if self.screen == Screen::Workspace {
                            if ui
                                .add_enabled(!self.locking, egui::Button::new(t("lock")))
                                .clicked()
                            {
                                self.lock(ctx);
                            }
                            if ui
                                .add_enabled(
                                    !self.busy,
                                    egui::Button::new(t("save")).fill(accent(self.prefs.dark)),
                                )
                                .clicked()
                            {
                                self.save(None);
                            }
                        }
                    });
                });
            });
        egui::TopBottomPanel::bottom("status")
            .frame(
                egui::Frame::new()
                    .fill(surface(self.prefs.dark))
                    .inner_margin(egui::Margin::symmetric(24, 10)),
            )
            .show(ctx, |ui| {
                if let Some(error) = self.error {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(
                            if self.prefs.dark {
                                Color32::from_rgb(255, 168, 162)
                            } else {
                                Color32::from_rgb(153, 37, 40)
                            },
                            t(error),
                        );
                        if ui.small_button("×").on_hover_text(t("hide")).clicked() {
                            self.error = None;
                        }
                    });
                    if let Some(path) = &self.error_detail {
                        ui.label(path.display().to_string());
                    }
                } else if self.busy {
                    ui.horizontal(|ui| {
                        ui.label(t("busy"));
                        if self.can_cancel && ui.button(t("cancel")).clicked() {
                            self.cancel.store(true, Ordering::SeqCst);
                        }
                    });
                } else if let Some((key, _)) = self.notice {
                    ui.colored_label(accent_text(self.prefs.dark), t(key));
                } else if self.update.is_some() && self.staged.is_none() {
                    if ui.link(t("update_available")).clicked() {
                        self.settings_open = true;
                    }
                } else {
                    ui.label(
                        RichText::new(t("local"))
                            .small()
                            .color(muted(self.prefs.dark)),
                    );
                }
            });
        match self.screen {
            Screen::Home => self.home(ctx),
            Screen::Unlock => self.unlock(ctx),
            Screen::Workspace => self.workspace(ctx),
        }
        if self.settings_open {
            self.settings(ctx);
        }
        if self.licenses_open {
            static LINES: std::sync::LazyLock<Vec<&'static str>> = std::sync::LazyLock::new(|| {
                include_str!("../LICENSE")
                    .lines()
                    .chain(include_str!("../assets/third-party-licenses.txt").lines())
                    .collect()
            });
            let mut open = true;
            egui::Window::new(self.t("licenses"))
                .id(egui::Id::new("licenses_window"))
                .open(&mut open)
                .default_width(700.)
                .default_height(500.)
                .show(ctx, |ui| {
                    ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                    let row_height = ui.text_style_height(&egui::TextStyle::Monospace);
                    egui::ScrollArea::both().show_rows(ui, row_height, LINES.len(), |ui, range| {
                        for line in &LINES[range] {
                            ui.label(RichText::new(*line).monospace());
                        }
                    });
                });
            self.licenses_open = open;
        }
        if self.group_dialog.is_some() {
            self.group_editor(ctx);
        }
        if self.generator_open {
            self.password_generator(ctx);
        }
        if self.key_editor.is_some() {
            self.key_editor(ctx);
        }
        if self.prompt.is_some() {
            self.prompt(ctx);
        }
        if self.reveal {
            ctx.request_repaint_after(Duration::from_secs(15));
        }
    }
    fn home(&mut self, ctx: &egui::Context) {
        let dark = self.prefs.dark;
        let empty = self.prefs.recent.is_empty();
        egui::CentralPanel::default().show(ctx, |ui| {
            let top = if empty {
                ((ui.available_height() - 208.) * 0.46).max(24.)
            } else {
                32.
            };
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.add_space(top);
                    ui.vertical_centered(|ui| {
                        let width = ui.available_width().min(560.);
                        ui.allocate_ui_with_layout(
                            Vec2::new(width, 0.),
                            egui::Layout::top_down(egui::Align::Center),
                            |ui| {
                                ui.set_width(width);
                                egui::Frame::new()
                                    .fill(surface(dark))
                                    .corner_radius(16)
                                    .inner_margin(egui::Margin::symmetric(20, 28))
                                    .show(ui, |ui| {
                                        ui.set_width(width - 40.);
                                        ui.vertical_centered(|ui| {
                                            ui.heading(
                                                RichText::new(self.t("vaults")).size(34.).strong(),
                                            );
                                            if empty {
                                                ui.label(
                                                    RichText::new(self.t("no_recent"))
                                                        .color(muted(dark)),
                                                );
                                            }
                                            ui.add_space(14.);
                                            let gap = 10.;
                                            let button_width =
                                                ((ui.available_width() - gap) / 2.).clamp(0., 168.);
                                            ui.allocate_ui_with_layout(
                                                Vec2::new(2. * button_width + gap, 46.),
                                                egui::Layout::left_to_right(egui::Align::Center),
                                                |ui| {
                                                    ui.spacing_mut().item_spacing.x = gap;
                                                    for (label, create) in
                                                        [("open", false), ("create", true)]
                                                    {
                                                        let button =
                                                            egui::Button::new(self.t(label))
                                                                .fill(if create {
                                                                    background(dark)
                                                                } else {
                                                                    ui.visuals().selection.bg_fill
                                                                })
                                                                .min_size(Vec2::new(
                                                                    button_width,
                                                                    46.,
                                                                ));
                                                        if ui
                                                            .add_enabled(!self.busy, button)
                                                            .clicked()
                                                        {
                                                            self.busy = true;
                                                            self.effects
                                                                .push(Effect::Choose(create));
                                                        }
                                                    }
                                                },
                                            );
                                        });
                                    });
                                if empty {
                                    return;
                                }
                                ui.add_space(24.);
                                ui.vertical(|ui| {
                                    ui.set_width(width);
                                    ui.label(RichText::new(self.t("recent")).strong());
                                    for path in &self.prefs.recent {
                                        let filename =
                                            path.file_name().unwrap_or_default().to_string_lossy();
                                        let folder = path.parent().unwrap_or(path).display();
                                        let response = ui
                                            .add_sized(
                                                [width, 48.],
                                                egui::Button::new(format!("{filename}\n{folder}"))
                                                    .wrap_mode(egui::TextWrapMode::Truncate),
                                            )
                                            .on_hover_text(path.display().to_string());
                                        if response.clicked() && !self.busy {
                                            self.path = Some(path.clone());
                                            self.new_vault = false;
                                            self.screen = Screen::Unlock;
                                            self.error = None;
                                        }
                                    }
                                });
                            },
                        );
                    });
                });
        });
    }
    fn unlock(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default().show(ctx, |ui| {
            egui::ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.add_space(24.);
                        let create = self.new_vault && !self.locked_snapshot;
                        ui.heading(
                            RichText::new(self.t(if create { "create" } else { "locked" }))
                                .size(30.),
                        );
                        ui.add_space(12.);
                        if let Some(path) = &self.path {
                            ui.label(
                                RichText::new(
                                    path.file_name().unwrap_or_default().to_string_lossy(),
                                )
                                .strong(),
                            );
                        }
                        ui.add_space(20.);
                        ui.allocate_ui_with_layout(
                            Vec2::new(440., 320.),
                            egui::Layout::top_down(egui::Align::Min),
                            |ui| {
                                ui.label(self.t(if self.lock_failed {
                                    "lock_failed"
                                } else if self.locked_unsaved {
                                    "encrypted_draft"
                                } else if create {
                                    "master_hint"
                                } else {
                                    "unlock_hint"
                                }));
                                ui.add_space(20.);
                                if ui
                                    .add_enabled(
                                        !self.busy,
                                        egui::Checkbox::new(
                                            &mut self.use_password,
                                            i18n::text(self.prefs.language, "use_master"),
                                        ),
                                    )
                                    .changed()
                                    && !self.use_password
                                {
                                    self.master.0.zeroize();
                                    self.confirmation.0.zeroize();
                                }
                                let edit = ui.add_enabled(
                                    !self.busy && self.use_password,
                                    egui::TextEdit::singleline(&mut self.master.0)
                                        .password(true)
                                        .desired_width(f32::INFINITY)
                                        .margin(Vec2::splat(10.)),
                                );
                                if create && self.use_password {
                                    ui.add_space(12.);
                                    ui.label(self.t("confirm_master"));
                                    ui.add(
                                        egui::TextEdit::singleline(&mut self.confirmation.0)
                                            .password(true)
                                            .desired_width(f32::INFINITY)
                                            .margin(Vec2::splat(10.)),
                                    );
                                }
                                ui.add_space(12.);
                                if let Some(create) = key_file_controls(
                                    ui,
                                    self.prefs.language,
                                    &mut self.key_file,
                                    !self.busy,
                                ) {
                                    self.busy = true;
                                    self.effects.push(Effect::KeyFile {
                                        create,
                                        target: KeyTarget::Unlock,
                                        epoch: self.privacy_epoch,
                                    });
                                }
                                ui.add_space(18.);
                                let submit = ui
                                    .add_enabled(
                                        !self.busy,
                                        egui::Button::new(self.t(if create {
                                            "create"
                                        } else {
                                            "unlock"
                                        }))
                                        .fill(accent(self.prefs.dark))
                                        .min_size(Vec2::new(440., 40.)),
                                    )
                                    .clicked()
                                    || (edit.lost_focus()
                                        && ui.input(|i| i.key_pressed(egui::Key::Enter))
                                        && !self.busy);
                                if submit {
                                    if let Some(error) = credential_error(
                                        self.use_password,
                                        &self.master.0,
                                        &self.confirmation.0,
                                        self.key_file.is_some(),
                                        create,
                                    ) {
                                        self.error = Some(error);
                                    } else {
                                        let password = self.use_password.then(|| {
                                            Zeroizing::new(std::mem::take(&mut self.master.0))
                                        });
                                        let credentials = CredentialsInput {
                                            password,
                                            key_file: self.key_file.clone(),
                                        };
                                        self.confirmation.0.zeroize();
                                        if self.locked_snapshot {
                                            self.command(Command::Unlock(credentials));
                                        } else if let Some(path) = self.path.clone() {
                                            self.command(Command::Open {
                                                path,
                                                credentials,
                                                create,
                                            });
                                        }
                                    }
                                }
                                ui.add_space(10.);
                                if !self.busy
                                    && !self.locked_snapshot
                                    && ui.button(self.t("back")).clicked()
                                {
                                    self.screen = Screen::Home;
                                    self.master.0.zeroize();
                                    self.confirmation.0.zeroize();
                                }
                                if !self.busy
                                    && self.locked_snapshot
                                    && !self.locked_unsaved
                                    && ui.button(self.t("vaults")).clicked()
                                {
                                    self.command(Command::Close);
                                }
                            },
                        );
                    });
                });
        });
    }
    fn workspace(&mut self, ctx: &egui::Context) {
        let language = self.prefs.language;
        let t = |key: &str| i18n::text(language, key).to_string();
        egui::SidePanel::left("groups")
            .exact_width(210.)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(surface(self.prefs.dark))
                    .inner_margin(18),
            )
            .show(ctx, |ui| {
                ui.add_space(12.);
                ui.label(
                    RichText::new(t("groups"))
                        .strong()
                        .color(muted(self.prefs.dark)),
                );
                ui.add_space(12.);
                if ui
                    .selectable_label(self.selected_group.is_none(), t("all"))
                    .clicked()
                {
                    self.selected_group = None;
                }
                for group in self.catalog.groups.clone() {
                    ui.horizontal(|ui| {
                        ui.add_space((group.depth as f32 * 12.).min(72.));
                        if ui
                            .selectable_label(self.selected_group == Some(group.id), &group.name)
                            .clicked()
                        {
                            self.selected_group = Some(group.id);
                        }
                    });
                }
                ui.add_space(20.);
                ui.add_enabled_ui(!self.busy, |ui| {
                    if ui.button(format!("+ {}", t("add_group"))).clicked() {
                        self.group_name.clear();
                        self.group_dialog = Some(None);
                    }
                    if let Some(id) = self.selected_group {
                        if ui.small_button(t("rename")).clicked() {
                            self.group_name = self
                                .catalog
                                .groups
                                .iter()
                                .find(|g| g.id == id)
                                .map(|g| g.name.clone())
                                .unwrap_or_default();
                            self.group_dialog = Some(Some(id));
                        }
                        if ui.small_button(t("delete_group")).clicked() {
                            self.command(Command::DeleteGroup(id));
                            self.selected_group = None;
                        }
                    }
                });
                ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                    if ui.button(t("minimize")).clicked() {
                        self.lock(ctx);
                        self.effects.push(Effect::Hide);
                    }
                    if ui.button(t("save_copy")).clicked() && !self.busy {
                        self.effects.push(Effect::Export);
                        self.busy = true;
                    }
                    if ui.button(t("vaults")).clicked() && !self.busy {
                        self.try_navigate(Next::Home, ctx);
                    }
                });
            });
        egui::SidePanel::left("entries")
            .default_width(310.)
            .width_range(250. ..=430.)
            .resizable(true)
            .frame(
                egui::Frame::new()
                    .fill(surface(self.prefs.dark))
                    .inner_margin(20),
            )
            .show(ctx, |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.query)
                        .hint_text(t("search"))
                        .desired_width(f32::INFINITY)
                        .margin(Vec2::splat(9.)),
                );
                ui.add_space(18.);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(t("entries")).strong());
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(
                                !self.busy,
                                egui::Button::new(format!("+ {}", t("add_entry"))),
                            )
                            .clicked()
                        {
                            self.try_navigate(Next::New, ctx);
                        }
                    });
                });
                ui.add_space(12.);
                let entries = search(&self.catalog, self.selected_group, &self.query)
                    .into_iter()
                    .cloned()
                    .collect::<Vec<_>>();
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if entries.is_empty() {
                            ui.add_space(32.);
                            ui.label(
                                RichText::new(t(if self.catalog.entries.is_empty() {
                                    "empty_hint"
                                } else {
                                    "no_results"
                                }))
                                .color(muted(self.prefs.dark)),
                            );
                        }
                        for entry in entries {
                            let selected = self.draft.as_ref().and_then(|e| e.id) == Some(entry.id);
                            let response = ui.add_sized(
                                [ui.available_width(), 62.],
                                egui::Button::new(
                                    RichText::new(format!("{}\n{}", entry.title, entry.username))
                                        .size(15.),
                                )
                                .selected(selected),
                            );
                            if response.clicked() && !self.busy {
                                self.try_navigate(Next::Entry(entry.id), ctx);
                            }
                            ui.add_space(6.);
                        }
                    });
            });
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(background(self.prefs.dark))
                    .inner_margin(28),
            )
            .show(ctx, |ui| {
                if self.draft.is_none() {
                    ui.vertical_centered(|ui| {
                        ui.add_space(130.);
                        ui.heading(self.t(if self.catalog.entries.is_empty() {
                            "empty"
                        } else {
                            "select"
                        }));
                        ui.add_space(16.);
                        if ui.button(self.t("add_entry")).clicked() && !self.busy {
                            self.navigate(Next::New, ctx);
                        }
                    });
                    return;
                }
                let language = self.prefs.language;
                let t = |key: &str| i18n::text(language, key).to_string();
                let mut draft = self.draft.take().unwrap_or_default();
                let mut changed = false;
                ui.heading(if draft.title.is_empty() {
                    t("add_entry")
                } else {
                    draft.title.clone()
                });
                ui.add_space(20.);
                ui.add_enabled_ui(!self.busy, |ui| {
                    egui::ScrollArea::vertical()
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            changed |= field(ui, &t("title"), &mut draft.title, false);
                            ui.add_space(14.);
                            ui.label(t("group"));
                            egui::ComboBox::from_id_salt("entry_group")
                                .selected_text(
                                    self.catalog
                                        .groups
                                        .iter()
                                        .find(|g| g.id == draft.group)
                                        .map(|g| g.name.as_str())
                                        .unwrap_or(""),
                                )
                                .width(ui.available_width())
                                .show_ui(ui, |ui| {
                                    for g in &self.catalog.groups {
                                        changed |= ui
                                            .selectable_value(
                                                &mut draft.group,
                                                g.id,
                                                format!("{}{}", "  ".repeat(g.depth), g.name),
                                            )
                                            .changed();
                                    }
                                });
                            ui.add_space(14.);
                            changed |= field(ui, &t("username"), &mut draft.username, false);
                            ui.add_space(14.);
                            ui.horizontal(|ui| {
                                ui.label(t("password"));
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui
                                            .small_button(t(if self.reveal {
                                                "hide"
                                            } else {
                                                "reveal"
                                            }))
                                            .clicked()
                                        {
                                            self.reveal = !self.reveal;
                                            self.reveal_until = if self.reveal {
                                                Some(Instant::now() + Duration::from_secs(15))
                                            } else {
                                                None
                                            };
                                        }
                                        if ui.small_button(t("copy")).clicked()
                                            && let Some(clipboard) = &self.clipboard
                                        {
                                            let _ = clipboard.send(
                                                passwords_keeper::service::ClipboardCommand::Copy(
                                                    Zeroizing::new(draft.password.clone()),
                                                    Duration::from_secs(
                                                        self.prefs.clipboard_seconds as u64,
                                                    ),
                                                ),
                                            );
                                            self.flash("copied");
                                        }
                                    },
                                );
                            });
                            changed |= ui
                                .add(
                                    egui::TextEdit::singleline(&mut draft.password)
                                        .password(!self.reveal)
                                        .desired_width(f32::INFINITY)
                                        .margin(Vec2::splat(9.)),
                                )
                                .changed();
                            if ui.small_button(t("generate")).clicked() {
                                self.generator_open = true;
                                match self.generator.generate() {
                                    Ok(value) => self.generated.0 = (*value).clone(),
                                    Err(e) => self.error = Some(error_key(&e)),
                                }
                            }
                            ui.add_space(14.);
                            changed |= field(ui, &t("url"), &mut draft.url, false);
                            ui.add_space(14.);
                            ui.label(t("notes"));
                            changed |= ui
                                .add(
                                    egui::TextEdit::multiline(&mut draft.notes)
                                        .desired_width(f32::INFINITY)
                                        .desired_rows(5)
                                        .margin(Vec2::splat(9.)),
                                )
                                .changed();
                            ui.add_space(18.);
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(t("attachments")).strong());
                                if let Some(entry) = draft.id
                                    && ui.small_button(t("add_attachment")).clicked()
                                {
                                    self.busy = true;
                                    self.effects.push(Effect::Attachment {
                                        entry,
                                        name: None,
                                        epoch: self.privacy_epoch,
                                    });
                                }
                            });
                            ui.label(
                                RichText::new(t(if draft.id.is_none() {
                                    "apply_before_attachment"
                                } else {
                                    "attachment_hint"
                                }))
                                .small()
                                .color(muted(self.prefs.dark)),
                            );
                            if let Some(entry) = draft.id {
                                for item in &draft.attachments {
                                    ui.push_id(&item.name, |ui| {
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(format!(
                                                "{} · {} KiB",
                                                item.name,
                                                item.size.div_ceil(1024)
                                            ));
                                            if ui.small_button(t("save_attachment")).clicked() {
                                                self.busy = true;
                                                self.effects.push(Effect::Attachment {
                                                    entry,
                                                    name: Some(item.name.clone()),
                                                    epoch: self.privacy_epoch,
                                                });
                                            }
                                            if ui
                                                .small_button(t("remove_key_file"))
                                                .on_hover_text(t("remove_attachment"))
                                                .clicked()
                                            {
                                                self.prompt = Some(Prompt::RemoveAttachment(
                                                    entry,
                                                    item.name.clone(),
                                                ));
                                            }
                                        })
                                    });
                                }
                            }
                            ui.add_space(20.);
                            ui.horizontal(|ui| {
                                if ui
                                    .add_enabled(
                                        self.draft_dirty || changed,
                                        egui::Button::new(t("apply")).fill(accent(self.prefs.dark)),
                                    )
                                    .clicked()
                                {
                                    self.command(Command::Apply(draft.clone()));
                                }
                                if ui.button(t("cancel")).clicked() {
                                    if let Some(id) = draft.id {
                                        self.command(Command::Entry(id));
                                    } else {
                                        draft = EntryDraft::default();
                                        self.draft_dirty = false;
                                    }
                                }
                                if let Some(id) = draft.id {
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui
                                                .button(RichText::new(t("delete")).color(
                                                    if self.prefs.dark {
                                                        Color32::from_rgb(255, 168, 162)
                                                    } else {
                                                        Color32::from_rgb(153, 37, 40)
                                                    },
                                                ))
                                                .clicked()
                                            {
                                                self.prompt = Some(Prompt::Delete(id));
                                            }
                                        },
                                    );
                                }
                            });
                        });
                });
                self.draft_dirty |= changed;
                self.draft = Some(draft);
            });
    }
    fn key_editor(&mut self, ctx: &egui::Context) {
        let Some(mut editor) = self.key_editor.take() else {
            return;
        };
        let language = self.prefs.language;
        let t = |key: &str| i18n::text(language, key).to_string();
        let mut open = true;
        let mut dismiss = false;
        egui::Window::new(t("change_key"))
            .id(egui::Id::new("change_master_key"))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(460.)
            .show(ctx, |ui| {
                ui.label(t("change_key_hint"));
                ui.add_space(14.);
                ui.add_enabled_ui(!self.busy, |ui| {
                    if ui
                        .checkbox(&mut editor.use_password, t("use_master"))
                        .changed()
                        && !editor.use_password
                    {
                        editor.password.0.zeroize();
                        editor.confirmation.0.zeroize();
                    }
                    if editor.use_password {
                        field(ui, &t("new_master"), &mut editor.password.0, true);
                        field(ui, &t("confirm_master"), &mut editor.confirmation.0, true);
                    }
                    ui.add_space(12.);
                    if let Some(create) =
                        key_file_controls(ui, language, &mut editor.key_file, true)
                    {
                        self.busy = true;
                        self.effects.push(Effect::KeyFile {
                            create,
                            target: KeyTarget::Rekey,
                            epoch: self.privacy_epoch,
                        });
                    }
                    ui.add_space(18.);
                    if self.draft_dirty {
                        ui.label(t("apply_before_key"));
                    }
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(!self.draft_dirty, egui::Button::new(t("change_key")))
                            .clicked()
                        {
                            if let Some(error) = credential_error(
                                editor.use_password,
                                &editor.password.0,
                                &editor.confirmation.0,
                                editor.key_file.is_some(),
                                true,
                            ) {
                                self.error = Some(error);
                            } else {
                                self.pending_rekey =
                                    Some((editor.use_password, editor.key_file.clone()));
                                let credentials = CredentialsInput {
                                    password: editor.use_password.then(|| {
                                        Zeroizing::new(std::mem::take(&mut editor.password.0))
                                    }),
                                    key_file: editor.key_file.clone(),
                                };
                                editor.confirmation.0.zeroize();
                                self.cancel = Arc::new(AtomicBool::new(false));
                                self.command(Command::Rekey {
                                    credentials,
                                    cancel: self.cancel.clone(),
                                });
                            }
                        }
                        dismiss = ui.button(t("cancel")).clicked();
                    });
                });
            });
        if self.busy || (open && !dismiss) {
            self.key_editor = Some(editor);
        }
    }
    fn group_editor(&mut self, ctx: &egui::Context) {
        let rename = self.group_dialog.flatten();
        let mut open = true;
        egui::Window::new(self.t(if rename.is_some() {
            "rename"
        } else {
            "add_group"
        }))
        .id(egui::Id::new("group_editor"))
        .open(&mut open)
        .collapsible(false)
        .resizable(false)
        .show(ctx, |ui| {
            ui.label(self.t("group_name"));
            ui.add(egui::TextEdit::singleline(&mut self.group_name).char_limit(256));
            ui.add_space(12.);
            if ui.button(self.t("apply")).clicked() {
                let name = std::mem::take(&mut self.group_name);
                if let Some(id) = rename {
                    self.command(Command::RenameGroup(id, name));
                } else {
                    self.command(Command::AddGroup(
                        self.selected_group.unwrap_or(self.catalog.groups[0].id),
                        name,
                    ));
                }
                self.group_dialog = None;
            }
        });
        if !open {
            self.group_dialog = None;
        }
    }
    fn password_generator(&mut self, ctx: &egui::Context) {
        let mut open = true;
        let language = self.prefs.language;
        let t = |key: &str| i18n::text(language, key).to_string();
        egui::Window::new(t("generator"))
            .id(egui::Id::new("generator"))
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(390.)
            .show(ctx, |ui| {
                ui.add(egui::Slider::new(&mut self.generator.length, 8..=128).text(t("length")));
                ui.checkbox(&mut self.generator.lower, t("lower"));
                ui.checkbox(&mut self.generator.upper, t("upper"));
                ui.checkbox(&mut self.generator.digits, t("digits"));
                ui.checkbox(&mut self.generator.symbols, t("symbols"));
                ui.checkbox(&mut self.generator.ambiguous, t("ambiguous"));
                ui.add_space(14.);
                ui.add(
                    egui::TextEdit::singleline(&mut self.generated.0)
                        .password(true)
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(14.);
                ui.horizontal(|ui| {
                    if ui.button(t("generate")).clicked() {
                        match self.generator.generate() {
                            Ok(value) => self.generated.0 = (*value).clone(),
                            Err(e) => self.error = Some(error_key(&e)),
                        }
                    }
                    if ui.button(t("use_password")).clicked() {
                        if let Some(draft) = self.draft.as_mut() {
                            draft.password.zeroize();
                            draft.password = std::mem::take(&mut self.generated.0);
                            self.draft_dirty = true;
                        }
                        self.generator_open = false;
                    }
                });
            });
        if !open {
            self.generator_open = false;
            self.generated.0.zeroize();
        }
    }
    fn prompt(&mut self, ctx: &egui::Context) {
        let Some(prompt) = self.prompt.clone() else {
            return;
        };
        let message = match &prompt {
            Prompt::Draft(Next::Home | Next::Install | Next::Quit) => "leave_prompt",
            Prompt::Draft(_) => "draft_prompt",
            Prompt::Delete(_) => "delete_confirm",
            Prompt::RemoveAttachment(..) => "remove_attachment_confirm",
            Prompt::Quit => "quit_prompt",
            Prompt::LockedQuit => "quit_locked",
        };
        egui::Modal::new(egui::Id::new("confirm")).show(ctx, |ui| {
            ui.set_width(440.);
            ui.heading(self.t(message));
            ui.add_space(22.);
            ui.horizontal(|ui| {
                match prompt {
                    Prompt::Draft(next) => {
                        let needs_save = matches!(next, Next::Quit | Next::Home | Next::Install);
                        if ui
                            .button(self.t(if needs_save { "save" } else { "apply" }))
                            .clicked()
                        {
                            self.prompt = None;
                            self.next = Some(next);
                            if needs_save {
                                self.save(None);
                            } else if let Some(draft) = self.draft.clone() {
                                self.command(Command::Apply(draft));
                            }
                        }
                        if ui.button(self.t("discard")).clicked() {
                            self.draft = None;
                            self.draft_dirty = false;
                            self.prompt = None;
                            if matches!(next, Next::Home) {
                                self.catalog.dirty = false;
                            }
                            self.navigate(next, ctx);
                        }
                    }
                    Prompt::Quit => {
                        if ui.button(self.t("save")).clicked() {
                            self.prompt = None;
                            self.next = Some(Next::Quit);
                            self.save(None);
                        }
                        if ui.button(self.t("discard")).clicked() {
                            self.close_requested = true;
                        }
                    }
                    Prompt::LockedQuit => {
                        if ui.button(self.t("unlock")).clicked() {
                            self.prompt = None;
                            self.settings_open = false;
                        }
                        if ui.button(self.t("discard")).clicked() {
                            self.close_requested = true;
                        }
                    }
                    Prompt::Delete(id) => {
                        if ui.button(self.t("delete")).clicked() {
                            self.draft = None;
                            self.draft_dirty = false;
                            self.prompt = None;
                            self.command(Command::DeleteEntry(id));
                        }
                    }
                    Prompt::RemoveAttachment(entry, name) => {
                        if ui.button(self.t("remove_attachment")).clicked() {
                            self.prompt = None;
                            self.command(Command::RemoveAttachment { entry, name });
                        }
                    }
                }
                if ui.button(self.t("cancel")).clicked() {
                    self.prompt = None;
                }
            });
        });
    }
}
fn field(ui: &mut egui::Ui, label: &str, value: &mut String, password: bool) -> bool {
    ui.label(label);
    ui.add(
        egui::TextEdit::singleline(value)
            .password(password)
            .desired_width(f32::INFINITY)
            .margin(Vec2::splat(9.)),
    )
    .changed()
}
fn credential_error(
    use_password: bool,
    password: &str,
    confirmation: &str,
    key_file: bool,
    creating: bool,
) -> Option<&'static str> {
    if !use_password && !key_file {
        return Some("err_key_required");
    }
    if use_password && password.len() > 4096 {
        return Some("err_limit");
    }
    if use_password && creating && (password != confirmation || password.chars().count() < 12) {
        return Some("err_password");
    }
    None
}
fn key_file_controls(
    ui: &mut egui::Ui,
    language: Language,
    path: &mut Option<PathBuf>,
    enabled: bool,
) -> Option<bool> {
    let t = |key: &str| i18n::text(language, key).to_string();
    let mut action = None;
    ui.add_enabled_ui(enabled, |ui| {
        ui.label(t("key_file"));
        if let Some(file) = path.as_ref() {
            ui.label(file.file_name().unwrap_or_default().to_string_lossy())
                .on_hover_text(file.display().to_string());
        } else {
            ui.label(RichText::new(t("no_key_file")).small());
        }
        ui.horizontal_wrapped(|ui| {
            if ui.button(t("choose_key_file")).clicked() {
                action = Some(false);
            }
            if ui.button(t("create_key_file")).clicked() {
                action = Some(true);
            }
            if path.is_some() && ui.small_button(t("remove_key_file")).clicked() {
                *path = None;
            }
        });
        ui.label(RichText::new(t("key_file_hint")).small());
    });
    action
}
#[cfg(test)]
mod capture;
#[cfg(test)]
mod tests {
    use super::*;
    pub(super) fn harness() -> (App, mpsc::Receiver<Command>, egui::Context) {
        let (tx, rx) = mpsc::channel();
        let prefs = Settings {
            startup_updates: false,
            ..Default::default()
        };
        (App::new(tx, prefs), rx, egui::Context::default())
    }
    fn open(app: &mut App, ctx: &egui::Context) {
        let mut catalog = Catalog::default();
        catalog.groups.push(passwords_keeper::vault::GroupSummary {
            id: Uuid::new_v4(),
            name: "Synthetic".into(),
            depth: 0,
        });
        app.event(
            Event::Worker(Response::Opened {
                catalog,
                path: PathBuf::from("synthetic.kdbx"),
                draft: None,
            }),
            ctx,
        );
        app.effects.clear();
    }
    #[test]
    fn disabled_startup_checks_emit_no_network_effect() {
        let (app, _, _) = harness();
        assert!(
            !app.effects
                .iter()
                .any(|e| matches!(e, Effect::CheckUpdates(_)))
        );
    }
    fn settings_frame(app: &mut App, ctx: &egui::Context, events: Vec<egui::Event>) {
        app.apply_style(ctx);
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(980., 640.),
                )),
                events,
                ..Default::default()
            },
            |ctx| {
                if app.settings_open {
                    app.settings(ctx);
                }
            },
        );
    }
    #[test]
    fn appearance_selection_survives_reload_and_missing_choice_defaults_to_dark() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        assert!(Settings::load(&path).dark);
        std::fs::write(&path, r#"{"startup_updates":false,"idle_minutes":11}"#).unwrap();
        assert!(Settings::load(&path).dark);

        let (sender, _commands) = mpsc::channel();
        for (key, dark) in [("light", false), ("dark", true)] {
            let ctx = egui::Context::default();
            let mut app = App::new(sender.clone(), Settings::load(&path));
            app.settings_open = true;
            for _ in 0..3 {
                settings_frame(&mut app, &ctx, vec![]);
            }
            let position = ctx
                .data(|data| data.get_temp::<egui::Rect>(egui::Id::new(key)))
                .unwrap()
                .center();
            let click = |pressed| egui::Event::PointerButton {
                pos: position,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            };
            settings_frame(
                &mut app,
                &ctx,
                vec![egui::Event::PointerMoved(position), click(true)],
            );
            settings_frame(&mut app, &ctx, vec![click(false)]);
            let [Effect::SavePreferences(prefs)] = app.effects.as_slice() else {
                panic!("Selecting an appearance must save it");
            };
            prefs.save(&path).unwrap();
            let saved = Settings::load(&path);
            assert_eq!(saved.dark, dark);
            assert_eq!(saved.idle_minutes, 11);
        }
    }

    #[test]
    fn splash_checkboxes_save_independently_and_preserve_legacy_preferences() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        std::fs::write(
            &path,
            r#"{"dark":false,"reduced_motion":true,"startup_updates":false,"idle_minutes":11}"#,
        )
        .unwrap();
        let (sender, _commands) = mpsc::channel();
        let initial = Settings::load(&path);
        assert!(initial.show_splash_on_launch);
        assert!(!initial.show_splash_from_tray);
        for (checkbox, launch, tray) in [
            ("splash_on_launch", false, false),
            ("splash_from_tray", false, true),
            ("splash_on_launch", true, true),
            ("splash_from_tray", true, false),
        ] {
            let ctx = egui::Context::default();
            let mut app = App::new(sender.clone(), Settings::load(&path));
            app.settings_open = true;
            for _ in 0..3 {
                settings_frame(&mut app, &ctx, vec![]);
            }
            let position = ctx
                .data(|data| data.get_temp::<egui::Rect>(egui::Id::new(checkbox)))
                .unwrap()
                .center();
            let mouse = |pressed| egui::Event::PointerButton {
                pos: position,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            };
            settings_frame(
                &mut app,
                &ctx,
                vec![egui::Event::PointerMoved(position), mouse(true)],
            );
            settings_frame(&mut app, &ctx, vec![mouse(false)]);
            let [Effect::SavePreferences(prefs)] = app.effects.as_slice() else {
                panic!("Changing a splash checkbox must queue one preferences save");
            };
            prefs.save(&path).unwrap();
            let saved = Settings::load(&path);
            assert_eq!(saved.show_splash_on_launch, launch);
            assert_eq!(saved.show_splash_from_tray, tray);
            assert!(!saved.dark);
            assert!(saved.reduced_motion);
            assert!(!saved.startup_updates);
            assert_eq!(saved.idle_minutes, 11);
        }
    }
    #[test]
    fn settings_close_button_and_escape_remain_closed() {
        for language in Language::ALL {
            let (mut app, _, ctx) = harness();
            app.prefs.language = language;
            app.settings_open = true;
            for _ in 0..3 {
                settings_frame(&mut app, &ctx, vec![]);
            }
            let rect = ctx
                .data(|data| data.get_temp::<egui::Rect>(egui::Id::new("test_settings_close")))
                .unwrap();
            assert!(
                rect.bottom() <= 640.,
                "close button outside the smallest viewport: {rect:?}, window {:?}",
                ctx.data(|data| data.get_temp::<egui::Rect>(egui::Id::new("test_settings_window")))
            );
            let pos = rect.center();
            settings_frame(
                &mut app,
                &ctx,
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed: true,
                        modifiers: Default::default(),
                    },
                ],
            );
            settings_frame(
                &mut app,
                &ctx,
                vec![egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed: false,
                    modifiers: Default::default(),
                }],
            );
            assert!(!app.settings_open);
            settings_frame(&mut app, &ctx, vec![]);
            assert!(!app.settings_open);
            app.settings_open = true;
            settings_frame(
                &mut app,
                &ctx,
                vec![egui::Event::Key {
                    key: egui::Key::Escape,
                    physical_key: None,
                    pressed: true,
                    repeat: false,
                    modifiers: Default::default(),
                }],
            );
            assert!(!app.settings_open);
        }
    }
    #[test]
    fn attachment_responses_preserve_unsaved_fields_and_stale_choosers_cannot_cross_lock() {
        let (mut app, rx, ctx) = harness();
        open(&mut app, &ctx);
        let id = Uuid::new_v4();
        let mut draft = EntryDraft::default();
        draft.id = Some(id);
        draft.title = "Unsaved title".into();
        draft.password = "Unsaved secret".into();
        app.draft = Some(draft);
        app.draft_dirty = true;
        app.event(
            Event::Worker(Response::Attachments {
                entry: id,
                catalog: app.catalog.clone(),
                items: vec![passwords_keeper::vault::AttachmentSummary {
                    name: "test.bin".into(),
                    size: 42,
                }],
                exported: false,
            }),
            &ctx,
        );
        assert_eq!(app.draft.as_ref().unwrap().title, "Unsaved title");
        assert_eq!(app.draft.as_ref().unwrap().attachments.len(), 1);
        assert!(app.draft_dirty);
        let epoch = app.privacy_epoch;
        app.lock(&ctx);
        let _ = rx.try_recv().unwrap();
        app.event(
            Event::AttachmentChosen {
                path: Some(PathBuf::from("synthetic.bin")),
                entry: id,
                name: None,
                epoch,
            },
            &ctx,
        );
        app.event(
            Event::KeyFileChosen {
                result: Ok(Some(PathBuf::from("stale.keyx"))),
                target: KeyTarget::Unlock,
                epoch,
            },
            &ctx,
        );
        assert!(rx.try_recv().is_err());
        assert!(app.key_file.is_none());
        assert!(app.draft.is_none());
    }
    #[test]
    fn completed_key_change_retains_unlock_method_when_lock_was_queued() {
        let (mut app, _, ctx) = harness();
        open(&mut app, &ctx);
        app.key_editor = Some(KeyEditor::default());
        app.pending_rekey = Some((false, Some(PathBuf::from("new-synthetic.keyx"))));
        app.lock(&ctx);
        assert!(app.key_editor.is_none());
        app.event(
            Event::Worker(Response::Rekeyed {
                catalog: Catalog::default(),
                warning: None,
            }),
            &ctx,
        );
        assert!(!app.use_password);
        assert_eq!(app.key_file, Some(PathBuf::from("new-synthetic.keyx")));
        assert!(app.locking);
        assert!(app.screen == Screen::Unlock);
        assert!(app.catalog.entries.is_empty());
    }
    #[test]
    fn dirty_navigation_waits_and_lock_clears_visible_owned_secrets() {
        let (mut app, rx, ctx) = harness();
        open(&mut app, &ctx);
        let mut draft = EntryDraft::default();
        draft.group = app.catalog.groups[0].id;
        draft.password = "synthetic secret".into();
        app.draft = Some(draft.clone());
        app.draft_dirty = true;
        app.master.0 = "synthetic master".into();
        app.generated.0 = "generated synthetic".into();
        app.try_navigate(Next::New, &ctx);
        assert!(app.prompt.is_some());
        assert!(rx.try_recv().is_err());
        app.lock(&ctx);
        assert!(app.draft.is_none());
        assert!(app.master.0.is_empty());
        assert!(app.generated.0.is_empty());
        assert!(app.catalog.entries.is_empty());
        assert!(app.locking);
        assert!(matches!(rx.try_recv().unwrap(), Command::Lock(Some(_))));
        app.event(Event::Worker(Response::Entry(draft)), &ctx);
        assert!(app.draft.is_none());
        app.event(Event::Worker(Response::Locked { unsaved: true }), &ctx);
        app.ask_quit();
        assert!(matches!(app.prompt, Some(Prompt::LockedQuit)));
        assert!(!app.close_requested);
    }
    #[test]
    fn windows_lock_during_unlock_is_applied_after_worker_completion() {
        let (mut app, rx, ctx) = harness();
        app.screen = Screen::Unlock;
        app.busy = true;
        app.event(Event::System(SystemEvent::SessionLocked), &ctx);
        assert!(app.lock_after_open);
        open(&mut app, &ctx);
        assert!(app.screen == Screen::Unlock);
        assert!(app.locking);
        assert!(matches!(rx.try_recv().unwrap(), Command::Lock(_)));
    }
    #[test]
    fn idle_and_reveal_deadlines_are_finite_without_rendering() {
        let (mut app, _, ctx) = harness();
        open(&mut app, &ctx);
        let start = app.last_activity;
        app.reveal = true;
        app.reveal_until = Some(start + Duration::from_secs(15));
        assert_eq!(app.deadline(), app.reveal_until);
        assert!(app.timers_at(&ctx, start + Duration::from_secs(16)));
        assert!(!app.reveal);
        assert!(app.reveal_until.is_none());
        assert!(app.screen == Screen::Workspace);
        assert!(app.timers_at(&ctx, start + Duration::from_secs(3601)));
        assert!(app.screen == Screen::Unlock);
        assert!(app.deadline().is_none());
    }
}
