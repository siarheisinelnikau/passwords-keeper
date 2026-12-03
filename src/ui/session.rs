//! Applies vault responses and user actions to presentation state.

use super::{App, Effect, Event, KeyTarget, Next, Prompt, Screen};
use passwords_keeper::{
    error::VaultError,
    native::SystemEvent,
    service::{Command, Response},
    vault::{Catalog, EntryDraft},
};
use std::{
    path::PathBuf,
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
use zeroize::Zeroize;

impl App {
    pub(super) fn command(&mut self, command: Command) {
        self.can_cancel = matches!(
            command,
            Command::Save { export: None, .. } | Command::Rekey { .. }
        );
        self.busy = true;
        self.error = None;
        self.error_detail = None;
        if self.worker.send(command).is_err() {
            self.busy = false;
            self.error = Some("err_file");
        }
    }
    pub(super) fn flash(&mut self, key: &'static str) {
        self.notice = Some((key, Instant::now() + Duration::from_secs(3)));
    }
    pub(super) fn clear_secrets(&mut self, ctx: &egui::Context) {
        self.draft = None;
        self.generated.0.zeroize();
        self.master.0.zeroize();
        self.confirmation.0.zeroize();
        self.key_editor = None;
        self.query.zeroize();
        self.reveal = false;
        self.reveal_until = None;
        for e in &mut self.catalog.entries {
            e.title.zeroize();
            e.username.zeroize();
            e.url.zeroize();
        }
        for g in &mut self.catalog.groups {
            g.name.zeroize();
        }
        self.catalog = Catalog::default();
        ctx.memory_mut(|m| m.data = Default::default());
    }
    pub fn lock(&mut self, ctx: &egui::Context) {
        if self.screen != Screen::Workspace || self.locking {
            return;
        }
        self.privacy_epoch = self.privacy_epoch.wrapping_add(1);
        let draft = if self.draft_dirty {
            self.draft.take()
        } else {
            None
        };
        self.locked_unsaved = self.catalog.dirty || draft.is_some();
        self.locking = true;
        self.screen = Screen::Unlock;
        self.locked_snapshot = true;
        self.settings_open = false;
        self.prompt = None;
        self.group_dialog = None;
        self.generator_open = false;
        self.command(Command::Lock(draft));
        self.clear_secrets(ctx);
        if let Some(clipboard) = &self.clipboard {
            let _ = clipboard.send(passwords_keeper::service::ClipboardCommand::Clear);
        }
    }
    pub fn activity(&mut self) {
        if self.screen == Screen::Workspace {
            self.last_activity = Instant::now();
        }
    }
    pub fn deadline(&self) -> Option<Instant> {
        let idle = if self.screen == Screen::Workspace {
            Some(self.last_activity + Duration::from_secs(self.prefs.idle_minutes as u64 * 60))
        } else {
            None
        };
        [idle, self.reveal_until, self.notice.map(|(_, until)| until)]
            .into_iter()
            .flatten()
            .min()
    }
    pub fn timers(&mut self, ctx: &egui::Context) -> bool {
        self.timers_at(ctx, Instant::now())
    }
    pub(super) fn timers_at(&mut self, ctx: &egui::Context, now: Instant) -> bool {
        let mut changed = false;
        if self.screen == Screen::Workspace
            && now.duration_since(self.last_activity)
                >= Duration::from_secs(self.prefs.idle_minutes as u64 * 60)
        {
            self.lock(ctx);
            changed = true;
        }
        if self.reveal_until.is_some_and(|t| now >= t) {
            self.reveal = false;
            self.reveal_until = None;
            changed = true;
        }
        if self.notice.is_some_and(|(_, t)| now >= t) {
            self.notice = None;
            changed = true;
        }
        changed
    }
    pub fn event(&mut self, event: Event, ctx: &egui::Context) {
        match event {
            Event::Worker(response) => {
                match response {
                    Response::Opened {
                        catalog,
                        path,
                        draft,
                    } => {
                        if self.locking {
                            return;
                        }
                        self.catalog = catalog;
                        self.path = Some(path.clone());
                        self.screen = Screen::Workspace;
                        self.busy = false;
                        self.locked_snapshot = false;
                        self.locked_unsaved = false;
                        self.last_activity = Instant::now();
                        self.selected_group = None;
                        self.draft_dirty = draft.is_some();
                        self.draft = draft;
                        self.prefs.remember(path);
                        self.effects
                            .push(Effect::SavePreferences(self.prefs.clone()));
                        self.lock_failed = false;
                        if self.lock_after_open {
                            self.lock_after_open = false;
                            self.lock(ctx);
                        }
                    }
                    Response::Entry(draft) => {
                        if !self.locking && self.screen == Screen::Workspace {
                            self.draft = Some(draft);
                            self.draft_dirty = false;
                            self.reveal = false;
                        }
                        self.busy = self.locking;
                    }
                    Response::Attachments {
                        entry,
                        catalog,
                        items,
                        exported,
                    } => {
                        self.busy = self.locking;
                        if !self.locking && self.screen == Screen::Workspace {
                            self.catalog = catalog;
                            if let Some(draft) = self.draft.as_mut()
                                && draft.id == Some(entry)
                            {
                                draft.attachments = items;
                            }
                            if exported {
                                self.flash("attachment_exported");
                            }
                        }
                    }
                    Response::Rekeyed { catalog, warning } => {
                        if let Some((use_password, key_file)) = self.pending_rekey.take() {
                            self.use_password = use_password;
                            self.key_file = key_file;
                        }
                        self.key_editor = None;
                        self.busy = self.locking;
                        if !self.locking && self.screen == Screen::Workspace {
                            self.catalog = catalog;
                            if let Some(path) = warning {
                                self.error = Some("err_recovered_conflict");
                                self.error_detail = Some(path);
                            } else {
                                self.flash("key_changed");
                            }
                        }
                    }
                    Response::Catalog {
                        catalog,
                        selected,
                        saved,
                    } => {
                        self.busy = self.locking;
                        if !self.locking && self.screen == Screen::Workspace {
                            self.catalog = catalog;
                            self.draft_dirty = false;
                            if let Some(id) = selected
                                && let Some(d) = self.draft.as_mut()
                            {
                                d.id = Some(id);
                            }
                            if saved {
                                self.flash("saved");
                            }
                            if let Some(next) = self.next.take() {
                                self.navigate(next, ctx);
                            }
                        }
                    }
                    Response::Locked { unsaved } => {
                        self.lock_failed = false;
                        self.locking = false;
                        self.busy = false;
                        self.locked_unsaved = unsaved;
                        self.draft_dirty = false;
                    }
                    Response::Closed => {
                        self.busy = false;
                        self.locked_snapshot = false;
                        self.locked_unsaved = false;
                        self.path = None;
                        self.key_file = None;
                        self.use_password = true;
                        self.pending_rekey = None;
                        self.screen = Screen::Home;
                        self.clear_secrets(ctx);
                    }
                    Response::Failed { error, lock_failed } => {
                        self.pending_rekey = None;
                        self.error_detail = if let VaultError::ConflictRecovered(path) = &error {
                            Some(path.clone())
                        } else {
                            None
                        };
                        self.busy = self.locking;
                        self.next = None;
                        if lock_failed {
                            // Privacy screen stays closed; explicit retry can re-authenticate.
                            self.locking = false;
                            self.busy = false;
                            self.locked_snapshot = true;
                            self.lock_failed = true;
                            self.error = Some("lock_failed");
                        } else {
                            self.error = Some(error_key(&error));
                        }
                    }
                }
            }
            Event::Chosen(path, create) => {
                self.busy = false;
                if let Some(path) = path {
                    self.path = Some(path);
                    self.new_vault = create;
                    self.screen = Screen::Unlock;
                    self.error = None;
                }
            }
            Event::ExportChosen(path) => self.export_selected(path),
            Event::KeyFileChosen {
                result,
                target,
                epoch,
            } => {
                if epoch != self.privacy_epoch {
                    return;
                }
                self.busy = self.locking;
                match result {
                    Ok(Some(path)) => match target {
                        KeyTarget::Unlock => self.key_file = Some(path),
                        KeyTarget::Rekey => {
                            if let Some(editor) = &mut self.key_editor {
                                editor.key_file = Some(path);
                            }
                        }
                    },
                    Ok(None) => {}
                    Err(error) => self.error = Some(error_key(&error)),
                }
            }
            Event::AttachmentChosen {
                path,
                entry,
                name,
                epoch,
            } => {
                if epoch != self.privacy_epoch || self.screen != Screen::Workspace {
                    return;
                }
                self.busy = self.locking;
                if let Some(path) = path {
                    self.command(if let Some(name) = name {
                        Command::ExportAttachment { entry, name, path }
                    } else {
                        Command::AddAttachment { entry, path }
                    });
                }
            }
            Event::UpdateChecked(result, startup) => {
                self.checking = false;
                match result {
                    Ok(Some(update)) => {
                        self.update = Some(update);
                        self.update_status = Some("update_available");
                    }
                    Ok(None) => {
                        if !startup {
                            self.update_status = Some("up_to_date");
                        }
                    }
                    Err(_) => {
                        self.update_status = Some("update_failed");
                    }
                }
            }
            Event::Progress(value) => self.progress = value,
            Event::Downloaded(result) => {
                self.downloading = false;
                match result {
                    Ok(stage) => {
                        self.staged = Some(stage);
                        self.update_status = Some("ready_restart");
                    }
                    Err(_) => self.update_status = Some("integrity_failed"),
                }
            }
            Event::ClipboardError => self.error = Some("err_clipboard"),
            Event::PreferencesSaved(false) => self.error = Some("err_file"),
            Event::InstallFinished(true) => self.close_requested = true,
            Event::InstallFinished(false) => {
                self.busy = false;
                self.update_status = Some("integrity_failed");
            }
            Event::Activate(_) => self.visible = true,
            Event::System(action) => match action {
                SystemEvent::SessionLocked | SystemEvent::Lock => {
                    if self.screen == Screen::Unlock && self.busy && !self.locking {
                        self.lock_after_open = true;
                    }
                    self.lock(ctx);
                }
                SystemEvent::Open(..) => self.visible = true,
                SystemEvent::Quit => self.ask_quit(),
            },
            Event::Initialized(_)
            | Event::Repaint(_)
            | Event::PreferencesSaved(true)
            | Event::Paste(_, _) => {}
        }
    }
    pub fn ask_quit(&mut self) {
        if self.locking || self.busy {
            return;
        }
        if self.locked_snapshot && self.locked_unsaved {
            self.prompt = Some(Prompt::LockedQuit);
        } else if self.catalog.dirty || self.draft_dirty {
            self.prompt = Some(Prompt::Quit);
        } else {
            self.close_requested = true;
        }
    }
    pub(super) fn try_navigate(&mut self, next: Next, ctx: &egui::Context) {
        if self.draft_dirty {
            self.prompt = Some(Prompt::Draft(next));
        } else {
            self.navigate(next, ctx);
        }
    }
    pub(super) fn navigate(&mut self, next: Next, ctx: &egui::Context) {
        self.prompt = None;
        self.reveal = false;
        self.reveal_until = None;
        match next {
            Next::Entry(id) => self.command(Command::Entry(id)),
            Next::New => {
                let mut draft = EntryDraft::default();
                draft.group = self.selected_group.unwrap_or(self.catalog.groups[0].id);
                self.draft = Some(draft);
                self.draft_dirty = false;
            }
            Next::Home => {
                if self.catalog.dirty {
                    self.prompt = Some(Prompt::Draft(Next::Home));
                } else {
                    self.clear_secrets(ctx);
                    self.command(Command::Close);
                }
            }
            Next::Quit => self.close_requested = true,
            Next::Install => {
                if let Some(stage) = self.staged.take() {
                    self.effects.push(Effect::Install(stage));
                    self.busy = true;
                }
            }
        }
    }
    pub(super) fn save(&mut self, export: Option<PathBuf>) {
        self.cancel = Arc::new(AtomicBool::new(false));
        self.command(Command::Save {
            draft: if self.draft_dirty {
                self.draft.clone()
            } else {
                None
            },
            export,
            cancel: self.cancel.clone(),
        });
    }
    pub fn export_selected(&mut self, path: Option<PathBuf>) {
        self.busy = false;
        if let Some(path) = path {
            self.save(Some(path));
        }
    }
}

pub(super) fn error_key(error: &VaultError) -> &'static str {
    match error {
        VaultError::Credentials => "err_credentials",
        VaultError::CredentialsRequired => "err_key_required",
        VaultError::KeyFile => "err_key_file",
        VaultError::AttachmentExists => "err_attachment_exists",
        VaultError::Corrupt => "err_corrupt",
        VaultError::Unsupported => "err_unsupported",
        VaultError::Limit => "err_limit",
        VaultError::Conflict => "err_conflict",
        VaultError::ConflictRecovered(_) => "err_recovered_conflict",
        VaultError::Cancelled => "cancelled",
        VaultError::InvalidEntry | VaultError::NotFound => "err_entry",
        VaultError::Clipboard => "err_clipboard",
        VaultError::Random => "err_random",
        _ => "err_file",
    }
}
