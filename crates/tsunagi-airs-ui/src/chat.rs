//! A standalone native window. Generation and replication belong to the agent.
use crate::widgets::icon_button;
use egui::RichText;
use egui_phosphor::regular as icon;
use std::collections::BTreeMap;
use tsunagi::identity::ProfileInfo;
use tsunagi::iroh_types::EndpointId;
use tsunagi_ai::conversation::{
    ChatRef, Choice, Fold, FoldEvent, Page, Request, Submission, Summary,
};
mod client;
mod drawing;
mod highlight;
mod markdown;
pub use icons::show as provider_icon;
mod icons;
#[cfg(test)]
mod tests;
mod toolbar;
mod view;

#[derive(Default)]
struct State {
    notices: crate::notifications::Notifications,
    profile: Option<EndpointId>,
    device: Option<EndpointId>,
    name: String,
    profiles: Vec<ProfileInfo>,
    switching: bool,
    saved_drafts: BTreeMap<EndpointId, BTreeMap<Option<ChatRef>, String>>,
    connected: bool,
    rows: Vec<Summary>,
    choices: Vec<Choice>,
    active: Option<ChatRef>,
    page: Page,
    blocks: Vec<Vec<drawing::Block>>,
    end: Option<usize>,
    loading_page: bool,
    refresh_pending: bool,
    folds: Folds,
    // Preserve unsent text when browsing conversations.
    drafts: BTreeMap<Option<ChatRef>, String>,
    flight: Option<Submission>,
    draft_id: Option<(String, String, String, ChatRef)>,
    route: String,
    manual: bool,
    search: String,
    reveal_tab: bool,
    tab_width: f32,
    closed_tabs: std::collections::BTreeSet<ChatRef>,
    first: bool,
    rename: Option<String>,
    delete: bool,
    error: Option<String>,
    anchor: Option<(String, egui::Align)>,
    focus: bool,
}
impl State {
    fn report(&mut self, error: String) {
        if self.error.as_ref() != Some(&error) {
            let _ = self.notices.channel().send(Err(error.clone()));
        }
        self.error = Some(error);
    }
}
#[derive(Default)]
struct Folds {
    view: u64,
    history_end: Option<usize>,
    first_active: Option<(String, usize)>,
    states: BTreeMap<(String, usize), bool>,
    // Paired screens may receive a click before the corresponding message page.
    deferred: std::collections::VecDeque<((String, usize), bool)>,
    default_open: bool,
    last_order: Option<(u64, EndpointId)>,
}

impl Folds {
    fn open_view(&mut self) {
        *self = Self {
            view: self.view.wrapping_add(1),
            default_open: self.default_open,
            ..Default::default()
        };
    }

    fn observe(&mut self, page: &Page, blocks: &[Vec<drawing::Block>]) {
        let first = self.history_end.is_none();
        let end = *self.history_end.get_or_insert_with(|| {
            page.total
                .saturating_sub(page.messages.iter().filter(|m| m.pending).count())
        });
        for (i, (msg, parts)) in page.messages.iter().zip(blocks).enumerate() {
            if first && page.token.as_deref() == Some(&msg.id) {
                self.first_active = Some((
                    msg.id.clone(),
                    parts
                        .iter()
                        .rposition(|b| matches!(b, drawing::Block::Code { .. }))
                        .map_or(0, |n| n + 1),
                ));
            }
            for (index, _) in parts
                .iter()
                .enumerate()
                .filter(|(_, b)| matches!(b, drawing::Block::Code { .. }))
            {
                let live = page.start + i >= end
                    || self
                        .first_active
                        .as_ref()
                        .is_some_and(|(id, count)| id == &msg.id && index >= *count);
                self.states
                    .entry((msg.id.clone(), index))
                    .or_insert(live && self.default_open);
            }
        }
        self.deferred.retain(|(key, open)| {
            if let Some(state) = self.states.get_mut(key) {
                *state = *open;
                false
            } else {
                true
            }
        });
    }
    fn received(&mut self, event: FoldEvent) {
        if self.last_order.is_none_or(|old| event.order >= old) {
            self.default_open = event.fold.open;
            self.last_order = Some(event.order);
        }
        let key = (event.fold.message, event.fold.block as usize);
        if let Some(state) = self.states.get_mut(&key) {
            *state = event.fold.open;
        } else {
            self.deferred.retain(|(k, _)| *k != key);
            if self.deferred.len() == tsunagi::config::CHAT_FOLD_EVENTS {
                self.deferred.pop_front();
            }
            self.deferred.push_back((key, event.fold.open));
        }
    }
}
/// Native chat state shared by desktop and mobile viewports.
pub struct Chat {
    client: client::Client,
    s: State,
}
fn prefix(c: &Choice) -> String {
    format!("{}/{}/", c.peer, c.id)
}
/// Retain the reader's current rows on a page boundary. Only combine windows
/// of the same revision whose overlapping message IDs still agree.
fn merge_page(previous: &Page, mut next: Page) -> Page {
    let a = previous.start;
    let b = next.start;
    let old_end = a + previous.messages.len();
    let new_end = b + next.messages.len();
    let overlap = a.max(b)..old_end.min(new_end);
    if previous.version != next.version
        || previous.total != next.total
        || overlap.is_empty()
        || !overlap
            .clone()
            .all(|i| previous.messages[i - a].id == next.messages[i - b].id)
    {
        return next;
    }
    let limit = 3 * tsunagi::config::CHAT_PAGE_SIZE;
    let (start, end) = if b < a {
        (b, old_end.max(new_end).min(b + limit))
    } else {
        (a.max(new_end.saturating_sub(limit)), new_end)
    };
    let mut messages = Vec::with_capacity(end - start);
    if start < b {
        messages.extend_from_slice(&previous.messages[start - a..b - a]);
    }
    messages.append(&mut next.messages);
    if end > new_end {
        messages.extend_from_slice(&previous.messages[new_end - a..end - a]);
    }
    next.start = start;
    next.messages = messages;
    next
}
impl Chat {
    fn draft_widget(&self) -> egui::Id {
        egui::Id::new((
            "chat-draft",
            self.s.profile,
            self.s.active.as_ref().map(|c| (c.home, &c.id)),
        ))
    }

    /// Text and selection of the focused composer, in Unicode character offsets.
    pub fn focused_draft(&self, ctx: &egui::Context) -> Option<(egui::Id, &str, [usize; 2])> {
        let id = self.draft_widget();
        if !ctx.memory(|m| m.has_focus(id)) {
            return None;
        }
        let range = egui::TextEdit::load_state(ctx, id)?.cursor.char_range()?;
        let text = self.s.drafts.get(&self.s.active).map_or("", String::as_str);
        Some((id, text, [range.secondary.index, range.primary.index]))
    }

    /// Apply one native keyboard batch only while its original draft still has focus.
    pub fn edit_draft(
        &mut self,
        ctx: &egui::Context,
        id: egui::Id,
        text: String,
        selection: [usize; 2],
    ) -> bool {
        if id != self.draft_widget() || !ctx.memory(|m| m.has_focus(id)) {
            return false;
        }
        let count = text.chars().count();
        if count > tsunagi::config::CHAT_INPUT_BYTES || selection.iter().any(|&i| i > count) {
            return false;
        }
        let Some(mut state) = egui::TextEdit::load_state(ctx, id) else {
            return false;
        };
        use egui::text::{CCursor, CCursorRange};
        state.cursor.set_char_range(Some(CCursorRange::two(
            CCursor::new(selection[0]),
            CCursor::new(selection[1]),
        )));
        state.store(ctx, id);
        self.s.drafts.insert(self.s.active.clone(), text);
        true
    }

    fn reset_profile(&mut self, profile: EndpointId, name: String) {
        let mut saved = std::mem::take(&mut self.s.saved_drafts);
        if let Some(old) = self.s.profile {
            self.s.drafts.retain(|_, v| !v.is_empty());
            saved.insert(old, std::mem::take(&mut self.s.drafts));
        }
        self.s = State {
            drafts: saved.remove(&profile).unwrap_or_default(),
            saved_drafts: saved,
            profile: Some(profile),
            name,
            profiles: std::mem::take(&mut self.s.profiles),
            first: true,
            focus: true,
            ..Default::default()
        };
    }
    /// Switch context for hosts managing legacy profile selections.
    pub fn switch_profile(&mut self, target: &ProfileInfo) {
        if self.s.switching || self.s.flight.is_some() || self.s.profile == Some(target.id) {
            return;
        }
        if self
            .client
            .switch
            .try_send(tsunagi::identity::ProfileAction::Select(target.id))
            .is_ok()
        {
            self.reset_profile(target.id, target.name.clone());
            self.s.switching = true;
        } else {
            self.s.report("Could not switch profiles.".into());
        }
    }
    /// Attach the shared screen to the local platform's agent.
    pub fn new(ctx: &egui::Context, handle: &tokio::runtime::Handle, host: impl Host) -> Self {
        Self {
            client: client::Client::spawn(handle, ctx, host),
            s: State {
                first: true,
                focus: true,
                ..Default::default()
            },
        }
    }
    fn request(&mut self, req: Request) -> bool {
        if let Some(p) = self.s.profile
            && self.s.connected
            && self.client.tx.try_send((p, req)).is_ok()
        {
            true
        } else {
            self.s.report("The agent is not ready. Try again.".into());
            false
        }
    }
    fn fetch(&mut self, end: Option<usize>) {
        if let Some(chat) = self.s.active.clone()
            && self.request(Request::Page { chat, end })
        {
            self.s.end = end;
            self.s.loading_page = true;
        }
    }
    fn open(&mut self, chat: Option<ChatRef>) {
        self.s.folds.open_view();
        self.s.refresh_pending = false;
        if let Some(chat) = &chat {
            self.s.closed_tabs.remove(chat);
        }
        self.s.active = chat;
        self.s.reveal_tab = true;
        self.s.end = None;
        self.s.page = Page::default();
        self.s.blocks.clear();
        self.s.manual = false;
        self.s.rename = None;
        self.s.delete = false;
        self.s.anchor = None;
        self.s.focus = true;
        self.s.first = false;
        self.s.loading_page = false;
        self.fetch(None);
    }
    fn pick(&mut self, key: String) {
        if let Some(first) = self
            .s
            .choices
            .iter()
            .find(|c| prefix(c) == key)
            .and_then(|c| c.models.first())
        {
            self.s.route = format!("{key}{first}");
        }
    }
    fn changes(&mut self) {
        use client::Update;
        while let Ok(update) = self.client.rx.try_recv() {
            if self.s.switching && !matches!(&update, Update::Switched(_)) {
                continue;
            }
            match update {
                Update::Folds(events) => {
                    for event in events {
                        if self.s.active.as_ref() == Some(&event.fold.chat) {
                            self.s.folds.received(event);
                        }
                    }
                }
                Update::Switched(result) => {
                    self.s.switching = false;
                    if let Err(message) = result {
                        self.s.report(message);
                    }
                }
                Update::Profiles(entries) => {
                    if let Some(active) = entries.iter().find(|p| Some(p.id) == self.s.profile) {
                        self.s.name.clone_from(&active.name);
                    }
                    self.s.profiles = entries;
                }
                Update::Connected(p, device, name) => {
                    if self.s.profile != Some(p) {
                        self.reset_profile(p, name.clone());
                    }
                    self.s.profile = Some(p);
                    self.s.device = Some(device);
                    self.s.connected = true;
                    self.s.name = name;
                }
                Update::Offline(e) => {
                    self.s.connected = false;
                    self.s.report(e);
                    self.s.flight = None;
                    self.s.loading_page = false;
                }
                Update::Error(e) => {
                    self.s.report(e);
                    self.s.loading_page = false;
                }
                Update::Inbox(mut rows) => {
                    self.s.error = None;
                    let current = rows
                        .iter()
                        .find(|r| Some(&r.chat) == self.s.active.as_ref());
                    let previous = self
                        .s
                        .rows
                        .iter()
                        .find(|r| Some(&r.chat) == self.s.active.as_ref());
                    let refresh = current.is_some_and(|r| {
                        r.version != self.s.page.version
                            || r.pending
                            || previous.is_some_and(|p| p.pending)
                    });
                    let deleted = current.is_none() && previous.is_some();
                    // Replies must not reorder the tabs under the pointer.
                    let order: BTreeMap<_, _> = self
                        .s
                        .rows
                        .iter()
                        .enumerate()
                        .map(|(index, row)| (&row.chat, index))
                        .collect();
                    rows.sort_by_key(|r| order.get(&r.chat).copied().unwrap_or(usize::MAX));
                    self.s.rows = rows;
                    if self.s.first || deleted {
                        let chat = self.s.rows.first().map(|r| r.chat.clone());
                        self.open(chat);
                    } else if refresh {
                        if self.s.loading_page {
                            self.s.refresh_pending = true;
                        } else {
                            self.fetch(self.s.end);
                        }
                    }
                }
                Update::Catalog(rows) => {
                    self.s.choices = rows;
                    let missing = !self.s.choices.iter().any(|c| {
                        let key = prefix(c);
                        c.models
                            .iter()
                            .any(|m| self.s.route.strip_prefix(&key) == Some(m.as_str()))
                    });
                    if (self.s.route.is_empty() || (self.s.active.is_none() && missing))
                        && let Some(c) = self.s.choices.first()
                    {
                        self.pick(prefix(c));
                    }
                }
                Update::Page(chat, end, page)
                    if self.s.active.as_ref() == Some(&chat) && self.s.end == end =>
                {
                    let page = merge_page(&self.s.page, page);
                    self.s.loading_page = false;
                    if (!self.s.manual
                        || (self.s.route == self.s.page.model && page.model != self.s.page.model))
                        && !page.model.is_empty()
                    {
                        self.s.route.clone_from(&page.model);
                    }
                    let mut old: BTreeMap<_, _> = self
                        .s
                        .page
                        .messages
                        .iter()
                        .zip(std::mem::take(&mut self.s.blocks))
                        .map(|(m, b)| (m.id.as_str(), (m, b)))
                        .collect();
                    self.s.blocks = page
                        .messages
                        .iter()
                        .map(|m| {
                            let active = page.token.as_deref() == Some(&m.id);
                            if let Some((previous, blocks)) = old.remove(m.id.as_str())
                                && previous.content == m.content
                                && previous.provider == m.provider
                                && active == (self.s.page.token.as_deref() == Some(&m.id))
                                && (!active
                                    || (page.drawing == self.s.page.drawing
                                        && page.waiting == self.s.page.waiting
                                        && page.codex_activity == self.s.page.codex_activity))
                            {
                                return blocks;
                            }
                            let mut blocks = drawing::blocks(&m.content, active);
                            if active
                                && page.drawing
                                && !matches!(blocks.last(), Some(drawing::Block::Figure(_)))
                            {
                                blocks.push(drawing::Block::Pending("Drawing…"));
                            } else if active
                                && m.provider == "codex"
                                && !page.waiting
                                && !matches!(blocks.last(), Some(drawing::Block::Pending(_)))
                            {
                                use tsunagi_ai::conversation::CodexActivity;
                                let status = match page.codex_activity {
                                    Some(CodexActivity::Thinking) => "Codex is thinking…",
                                    Some(CodexActivity::Working) => "Codex is working…",
                                    None if m.content.is_empty() => "Waiting for Codex…",
                                    None => "Codex is responding…",
                                };
                                blocks.push(drawing::Block::Pending(status));
                            }
                            blocks
                        })
                        .collect();
                    self.s.folds.observe(&page, &self.s.blocks);
                    self.s.page = page;
                    if std::mem::take(&mut self.s.refresh_pending) {
                        self.fetch(self.s.end);
                    }
                }
                Update::Page(..) => {}
                Update::Sent(mid, result) => {
                    if let Some(sub) = self.s.flight.take().filter(|s| s.message == mid) {
                        match result {
                            Ok(()) => {
                                let key = Some(sub.chat.clone());
                                if self.s.drafts.get(&key) == Some(&sub.text) {
                                    self.s.drafts.remove(&key);
                                }
                                self.s.draft_id = None;
                                if self.s.active == key {
                                    self.fetch(None);
                                }
                            }
                            Err(e) => self.s.report(e),
                        }
                    }
                }
            }
        }
    }
    fn send(&mut self) {
        let Some(device) = self.s.device else { return };
        let text = self
            .s
            .drafts
            .get(&self.s.active)
            .cloned()
            .unwrap_or_default();
        let selected = self
            .s
            .choices
            .iter()
            .find(|c| c.online && self.s.route.starts_with(&prefix(c)));
        let remembered = !self.s.route.is_empty() && self.s.route == self.s.page.model;
        if self.s.flight.is_some()
            || text.trim().is_empty()
            || (!remembered
                && !selected.is_some_and(|c| {
                    c.models
                        .iter()
                        .any(|m| self.s.route == format!("{}{m}", prefix(c)))
                }))
        {
            return;
        }
        let network = selected.and_then(|c| c.network);
        let provider = selected.map(|c| c.provider.clone()).unwrap_or_default();
        let chat = self.s.active.clone().unwrap_or_else(|| ChatRef {
            home: device,
            id: hex::encode(rand::random::<[u8; 16]>()),
        });
        let mid = self
            .s
            .draft_id
            .as_ref()
            .filter(|(_, body, model, id)| body == &text && model == &self.s.route && id == &chat)
            .map(|(id, ..)| id.clone())
            .unwrap_or_else(|| hex::encode(rand::random::<[u8; 16]>()));
        let sub = Submission {
            chat: chat.clone(),
            message: mid.clone(),
            text: text.clone(),
            model: self.s.route.clone(),
            provider,
            network,
        };
        if self.request(Request::Send(sub.clone())) {
            self.s.draft_id = Some((mid, text.clone(), self.s.route.clone(), chat.clone()));
            if self.s.active.is_none() {
                self.s.drafts.remove(&None);
                self.s.drafts.insert(Some(chat.clone()), text);
                self.open(Some(chat));
            }
            self.s.manual = false;
            self.s.flight = Some(sub);
            self.s.focus = true;
        }
    }
}
impl Chat {
    /// Process stream and catalog events, then draw the conversation.
    pub fn show(&mut self, ctx: &egui::Context) {
        self.changes();
        self.draw(ctx);
    }
    /// Close an active dialog before leaving the screen via the system Back button.
    pub fn back(&mut self) -> bool {
        if self.s.delete {
            self.s.delete = false;
            true
        } else {
            self.s.rename.take().is_some()
        }
    }
}
/// OS-specific discovery and management of the same authenticated chat gateway.
pub trait Host: Send + Sync + 'static {
    /// Return the current profile and loopback gateway from the local agent.
    fn connect(
        &self,
    ) -> impl std::future::Future<
        Output = Result<(tsunagi::identity::Profiles, tsunagi_ai::Snapshot), String>,
    > + Send;
    /// Refresh labels and choices without opening a new chat session.
    fn profiles(
        &self,
    ) -> impl std::future::Future<Output = Result<tsunagi::identity::Profiles, String>> + Send {
        async { self.connect().await.map(|(profiles, _)| profiles) }
    }
    /// Rename an existing profile across paired devices.
    fn rename(
        &self,
        _id: EndpointId,
        _name: String,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send {
        async { Err("Profile renaming is unavailable on this host".into()) }
    }
    /// Delete an existing profile across paired devices.
    fn delete(
        &self,
        _id: EndpointId,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send {
        async { Err("Profile deletion is unavailable on this host".into()) }
    }
    /// Change the active agent profile.
    fn switch(
        &self,
        id: EndpointId,
    ) -> impl std::future::Future<Output = Result<(), String>> + Send;
}
