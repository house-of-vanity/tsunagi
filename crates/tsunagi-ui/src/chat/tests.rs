#![allow(clippy::unwrap_used, clippy::panic)]
use super::*;
use tokio::sync::mpsc;

#[test]
fn code_actions_receive_pointer_input_inside_the_message_context_menu() {
    let (tx, _) = mpsc::channel(8);
    let (_, rx) = mpsc::channel(8);
    let mut chat = Chat {
        client: client::Client {
            tx,
            rx,
            switch: mpsc::channel(1).0,
        },
        s: State {
            connected: true,
            ..Default::default()
        },
    };
    let content = "Ответ\n```python\nreturn 42\n```";
    chat.s.blocks.push(drawing::blocks(content, false));
    chat.s
        .page
        .messages
        .push(tsunagi_ai::conversation::Message {
            id: "m".into(),
            role: "assistant".into(),
            content: content.into(),
            provider: "codex".into(),
            model: String::new(),
            pending: false,
            notice: None,
            error: None,
        });
    let ctx = egui::Context::default();
    ctx.set_fonts(crate::app_fonts());
    let mut now = 0.;
    let mut frame = |events| {
        now += 0.2;
        ctx.run(
            egui::RawInput {
                time: Some(now),
                events,
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(740., 510.),
                )),
                ..Default::default()
            },
            |ctx| chat.draw(ctx),
        )
    };
    frame(vec![]);
    let mut output = frame(vec![]);
    for action in [icon::COPY, "Код · python"] {
        let pos = output
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text().contains(action) => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap();
        for pressed in [true, false] {
            output = frame(vec![
                egui::Event::PointerMoved(pos),
                egui::Event::PointerButton {
                    pos,
                    button: egui::PointerButton::Primary,
                    pressed,
                    modifiers: Default::default(),
                },
            ]);
        }
        if action == icon::COPY {
            assert!(
                output
                    .platform_output
                    .commands
                    .iter()
                    .any(|c| matches!(c,egui::OutputCommand::CopyText(t) if t=="return 42\n"))
            );
        }
        output = frame(vec![]);
    }
    assert!(
        output.shapes.iter().any(
            |s| matches!(&s.shape,egui::Shape::Text(t) if t.galley.text().contains("return 42"))
        )
    );
}

#[test]
fn both_bubble_styles_have_high_contrast_in_each_default_theme() {
    let luminance = |color: egui::Color32| {
        let c = egui::Rgba::from(color);
        0.2126 * c.r() + 0.7152 * c.g() + 0.0722 * c.b()
    };
    for theme in [egui::Visuals::light(), egui::Visuals::dark()] {
        for user in [false, true] {
            let fill = luminance(view::bubble_fill(&theme, user));
            let ink = luminance(theme.strong_text_color());
            assert!((fill.max(ink) + 0.05) / (fill.min(ink) + 0.05) >= 7.);
        }
    }
}

#[test]
fn previous_and_next_pages_keep_the_visible_rows_in_a_bounded_window() {
    let make = |start: usize| Page {
        version: 1,
        start,
        total: 120,
        messages: (start..start + 24)
            .map(|id| tsunagi_ai::conversation::Message {
                id: id.to_string(),
                role: "user".into(),
                content: "test".into(),
                model: String::new(),
                provider: String::new(),
                pending: false,
                notice: None,
                error: None,
            })
            .collect(),
        ..Default::default()
    };
    let mut page = make(96);
    for start in [74, 52, 30, 8, 0] {
        let next = merge_page(&page, make(start));
        assert!(next.messages.iter().any(|m| m.id == page.messages[0].id));
        assert!(next.messages.len() <= 3 * tsunagi::config::CHAT_PAGE_SIZE);
        assert_eq!(
            next.messages.last().unwrap().id,
            (start + next.messages.len() - 1).to_string()
        );
        page = next;
    }
    let forward = merge_page(&page, make(70));
    assert!(
        forward
            .messages
            .iter()
            .any(|m| m.id == page.messages.last().unwrap().id)
    );
    assert_eq!(forward.messages.last().unwrap().id, "93");
}
#[test]
fn selecting_the_next_provider_preserves_history_and_an_acknowledged_draft() {
    let (tx, mut requests) = mpsc::channel(8);
    let (updates, rx) = mpsc::channel(8);
    let mut chat = Chat {
        client: client::Client {
            tx,
            rx,
            switch: mpsc::channel(1).0,
        },
        s: Default::default(),
    };
    let p = tsunagi::DeviceIdentity::generate().endpoint_id();
    let thread = ChatRef {
        home: p,
        id: "0a".repeat(16),
    };
    let choice = Choice {
        peer: p,
        id: "0b".repeat(16),
        label: "Claude Code".into(),
        host: "Desktop".into(),
        provider: "claude".into(),
        online: true,
        network: None,
        models: vec!["auto".into()],
    };
    let route = format!("{}auto", prefix(&choice));
    chat.s.profile = Some(p);
    chat.s.device = Some(p);
    chat.s.connected = true;
    chat.s.active = Some(thread.clone());
    chat.s.choices.push(choice);
    chat.s.route = route.clone();
    chat.s.manual = true;
    chat.s
        .drafts
        .insert(Some(thread.clone()), "Продолжи".into());
    let page = Page {
        model: "old/endpoint/auto".into(),
        messages: vec![tsunagi_ai::conversation::Message {
            id: "previous".into(),
            role: "assistant".into(),
            content: "Первый ответ".into(),
            provider: "codex".into(),
            model: "old/endpoint/auto".into(),
            error: None,
            pending: false,
            notice: None,
        }],
        ..Default::default()
    };
    assert!(
        updates
            .try_send(client::Update::Page(thread.clone(), None, page))
            .is_ok()
    );
    chat.changes();
    assert_eq!(chat.s.route, route);
    assert_eq!(chat.s.page.messages[0].provider, "codex");
    let ctx = egui::Context::default();
    ctx.set_fonts(crate::app_fonts());
    for w in [380., 740.] {
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(w, 500.),
                )),
                ..Default::default()
            },
            |ctx| chat.draw(ctx),
        );
    }
    chat.send();
    let (_, Request::Send(sub)) = requests.try_recv().unwrap() else {
        panic!("expected turn")
    };
    assert_eq!((sub.model, sub.provider), (route, "claude".to_owned()));
    chat.s
        .drafts
        .insert(Some(thread.clone()), "Следующий вопрос".into());
    assert!(
        updates
            .try_send(client::Update::Sent(sub.message, Ok(())))
            .is_ok()
    );
    chat.changes();
    assert_eq!(chat.s.drafts[&Some(thread)], "Следующий вопрос");
}

#[test]
fn profile_selection_hides_the_old_session_and_ignores_queued_updates() {
    let (tx, _) = mpsc::channel(8);
    let (updates, rx) = mpsc::channel(8);
    let (switch, mut switching) = mpsc::channel(1);
    let mut chat = Chat {
        client: client::Client { tx, rx, switch },
        s: State::default(),
    };
    let first = tsunagi::DeviceIdentity::generate().endpoint_id();
    let second = tsunagi::identity::ProfileInfo {
        id: tsunagi::DeviceIdentity::generate().endpoint_id(),
        name: "Second".into(),
    };
    chat.s.profile = Some(first);
    chat.s.drafts.insert(None, "Private draft".into());
    chat.s.route = "old-provider".into();
    chat.switch_profile(&second);
    assert_eq!(switching.try_recv().unwrap(), second.id);
    assert!(chat.s.route.is_empty() && chat.s.drafts.is_empty());
    assert!(
        updates
            .try_send(client::Update::Connected(first, first, "Old".into()))
            .is_ok()
    );
    chat.changes();
    assert!(!chat.s.connected && chat.s.switching);
    assert!(updates.try_send(client::Update::Switched(Ok(()))).is_ok());
    assert!(
        updates
            .try_send(client::Update::Connected(second.id, first, "Second".into()))
            .is_ok()
    );
    chat.changes();
    assert_eq!(chat.s.profile, Some(second.id));
    assert!(chat.s.connected && chat.s.drafts.is_empty());
}

#[test]
fn dismissing_the_centered_delete_question_keeps_the_conversation() {
    let ctx = egui::Context::default();
    let (tx, mut requests) = mpsc::channel(8);
    let (_, rx) = mpsc::channel(8);
    let mut chat = Chat {
        client: client::Client {
            tx,
            rx,
            switch: mpsc::channel(1).0,
        },
        s: State::default(),
    };
    chat.s.delete = true;
    let mut draw = |events| {
        ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(740., 510.),
                )),
                events,
                ..Default::default()
            },
            |ctx| chat.draw(ctx),
        )
    };
    draw(vec![]);
    let frame = draw(vec![]);
    let question = frame
        .shapes
        .iter()
        .find_map(|s| match &s.shape {
            egui::Shape::Text(t) if t.galley.text() == "Удалить чат?" => {
                Some(t.visual_bounding_rect())
            }
            _ => None,
        })
        .unwrap();
    assert!(question.top() > 150. && question.bottom() < 330.);
    draw(vec![egui::Event::Key {
        key: egui::Key::Escape,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Default::default(),
    }]);
    assert!(!chat.s.delete);
    assert!(requests.try_recv().is_err());
}
