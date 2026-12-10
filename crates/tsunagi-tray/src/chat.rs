//! A standalone native window. Generation and replication belong to the agent.
use eframe::egui::{self, RichText};
use egui_phosphor::regular as icon;
use std::collections::BTreeMap;
use tsunagi::identity::ProfileInfo;
use tsunagi::iroh_types::EndpointId;
use tsunagi_ai::conversation::{ChatRef, Choice, Page, Request, Submission, Summary};
use tsunagi_ui::widgets::icon_button;
mod client;
mod drawing;
mod highlight;
pub(crate) mod icons;
#[cfg(test)]
mod tests;
mod view;

#[derive(Default)]
struct State {
    profile: Option<EndpointId>,
    device: Option<EndpointId>,
    name: String,
    profiles: Vec<ProfileInfo>,
    switching: bool,
    saved_drafts: BTreeMap<EndpointId, BTreeMap<Option<ChatRef>, String>>,
    connected: bool,
    rows: Vec<Summary>,
    choices: Vec<Choice>,
    models: BTreeMap<String, Vec<String>>,
    loading_models: BTreeMap<String, bool>,
    active: Option<ChatRef>,
    page: Page,
    blocks: Vec<Vec<drawing::Block>>,
    end: Option<usize>,
    loading_page: bool,
    // Preserve unsent text when browsing conversations.
    drafts: BTreeMap<Option<ChatRef>, String>,
    flight: Option<Submission>,
    draft_id: Option<(String, String, String, ChatRef)>,
    route: String,
    manual: bool,
    search: Option<String>,
    hidden: bool,
    first: bool,
    rename: Option<String>,
    delete: bool,
    error: Option<String>,
    anchor: Option<(String, egui::Align)>,
    focus: bool,
}
pub(crate) struct Chat {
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
            hidden: self.s.hidden,
            ..Default::default()
        };
    }
    fn switch_profile(&mut self, target: &ProfileInfo) {
        if self.s.switching || self.s.flight.is_some() || self.s.profile == Some(target.id) {
            return;
        }
        if self.client.switch.try_send(target.id).is_ok() {
            self.reset_profile(target.id, target.name.clone());
            self.s.switching = true;
        } else {
            self.s.error = Some("Не удалось переключить профиль.".into());
        }
    }
    pub(crate) fn new(cc: &eframe::CreationContext<'_>, handle: &tokio::runtime::Handle) -> Self {
        cc.egui_ctx.set_fonts(tsunagi_ui::app_fonts());
        Self {
            client: client::Client::spawn(handle, &cc.egui_ctx),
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
            self.s.error = Some("Агент пока не готов. Повторите попытку.".into());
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
        self.s.active = chat;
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
        if !self.s.route.starts_with(&key) {
            self.s.route = key.clone();
        }
        if let Some(models) = self.s.models.get(&key) {
            if let Some(first) = models.first()
                && !models.iter().any(|m| self.s.route == format!("{key}{m}"))
            {
                self.s.route = format!("{key}{first}");
            }
        } else if self.s.loading_models.get(&key) != Some(&true)
            && let Some(c) = self.s.choices.iter().find(|c| prefix(c) == key)
        {
            let cmd = Request::Models {
                peer: c.peer,
                endpoint: c.id.clone(),
            };
            if self.request(cmd) {
                self.s.loading_models.insert(key, true);
            }
        }
    }
    fn changes(&mut self) {
        use client::Update;
        while let Ok(update) = self.client.rx.try_recv() {
            if self.s.switching && !matches!(&update, Update::Switched(_)) {
                continue;
            }
            match update {
                Update::Switched(result) => {
                    self.s.switching = false;
                    if let Err(message) = result {
                        self.s.error = Some(message);
                    }
                }
                Update::Profiles(entries) => {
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
                    self.s.error = None;
                }
                Update::Offline(e) => {
                    self.s.connected = false;
                    self.s.error = Some(e);
                    self.s.flight = None;
                    self.s.loading_page = false;
                    self.s.loading_models.clear();
                }
                Update::Error(e) => {
                    self.s.error = Some(e);
                    self.s.loading_page = false;
                }
                Update::Inbox(rows) => {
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
                    self.s.rows = rows;
                    if self.s.first || deleted {
                        let chat = self.s.rows.first().map(|r| r.chat.clone());
                        self.open(chat);
                    } else if refresh {
                        self.fetch(self.s.end);
                    }
                }
                Update::Catalog(rows) => {
                    self.s.choices = rows;
                    self.s.models.retain(|key, _| {
                        self.s.choices.iter().any(|r| prefix(r) == *key && r.online)
                    });
                    if let Some(c) = self
                        .s
                        .choices
                        .iter()
                        .find(|c| c.online && self.s.route.starts_with(&prefix(c)))
                        .or_else(|| {
                            self.s
                                .route
                                .is_empty()
                                .then(|| self.s.choices.iter().find(|r| r.online))
                                .flatten()
                        })
                    {
                        self.pick(prefix(c));
                    }
                }
                Update::Models(key, result) => {
                    self.s.loading_models.remove(&key);
                    match result {
                        Ok(list) => {
                            let selected = self.s.route.starts_with(&key);
                            self.s.models.insert(key.clone(), list);
                            if selected {
                                self.pick(key);
                            }
                        }
                        Err(e) => {
                            if self.s.route.starts_with(&key) {
                                self.s.error = Some(e);
                            }
                        }
                    }
                }
                Update::Page(chat, end, page)
                    if self.s.active.as_ref() == Some(&chat) && self.s.end == end =>
                {
                    let page = merge_page(&self.s.page, page);
                    self.s.loading_page = false;
                    if !self.s.manual && !page.model.is_empty() {
                        self.s.route.clone_from(&page.model);
                        if let Some(c) = self
                            .s
                            .choices
                            .iter()
                            .find(|c| self.s.route.starts_with(&prefix(c)))
                        {
                            self.pick(prefix(c));
                        }
                    }
                    self.s.blocks = page
                        .messages
                        .iter()
                        .map(|m| {
                            let active = page.token.as_deref() == Some(&m.id);
                            let mut blocks = drawing::blocks(&m.content, active);
                            if active
                                && page.drawing
                                && !matches!(blocks.last(), Some(drawing::Block::Figure(_)))
                            {
                                blocks.push(drawing::Block::Pending("Рисую…"));
                            }
                            blocks
                        })
                        .collect();
                    self.s.page = page;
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
                            Err(e) => self.s.error = Some(e),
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
        let Some(c) = self
            .s
            .choices
            .iter()
            .find(|c| c.online && self.s.route.starts_with(&prefix(c)))
        else {
            return;
        };
        let key = prefix(c);
        let provider = c.provider.clone();
        if self.s.flight.is_some()
            || text.trim().is_empty()
            || !self
                .s
                .models
                .get(&key)
                .is_some_and(|m| m.iter().any(|m| self.s.route == format!("{key}{m}")))
        {
            return;
        }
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
        };
        if self.request(Request::Send(sub.clone())) {
            self.s.draft_id = Some((mid, text.clone(), self.s.route.clone(), chat.clone()));
            if self.s.active.is_none() {
                self.s.drafts.remove(&None);
                self.s.drafts.insert(Some(chat.clone()), text);
                self.open(Some(chat));
            }
            self.s.flight = Some(sub);
            self.s.focus = true;
        }
    }
}
impl eframe::App for Chat {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.changes();
        self.draw(ctx);
    }
}
