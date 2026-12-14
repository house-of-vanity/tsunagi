#![allow(clippy::unwrap_used, clippy::panic)]
use super::*;
use tokio::sync::mpsc;

#[test]
fn remote_profile_rename_updates_the_header_without_losing_the_draft() {
    let profile = tsunagi::DeviceIdentity::generate().endpoint_id();
    let (events, rx) = mpsc::channel(2);
    let mut chat = Chat {
        client: client::Client {
            tx: mpsc::channel(1).0,
            rx,
            switch: mpsc::channel(1).0,
        },
        s: State {
            profile: Some(profile),
            name: "Old".into(),
            ..Default::default()
        },
    };
    chat.s.drafts.insert(None, "Unsent 日本語".into());
    events
        .try_send(client::Update::Profiles(vec![
            tsunagi::identity::ProfileInfo {
                id: profile,
                name: "New name".into(),
            },
        ]))
        .unwrap();
    chat.changes();
    assert_eq!(chat.s.name, "New name");
    assert_eq!(chat.s.profile, Some(profile));
    assert_eq!(chat.s.drafts.get(&None).unwrap(), "Unsent 日本語");
}

#[test]
fn chat_tabs_use_one_top_row_and_reveal_the_selected_chat_without_losing_drafts() {
    for width in [320., 740., 1200.] {
        let ctx = egui::Context::default();
        ctx.set_fonts(crate::app_fonts());
        let peer = tsunagi::DeviceIdentity::generate().endpoint_id();
        let (tx, mut requests) = mpsc::channel(16);
        let mut chat = Chat {
            client: client::Client {
                tx,
                rx: mpsc::channel(1).1,
                switch: mpsc::channel(1).0,
            },
            s: State {
                profile: Some(peer),
                connected: true,
                ..Default::default()
            },
        };
        chat.s.rows = (0..20)
            .map(|i| Summary {
                chat: ChatRef {
                    home: peer,
                    id: format!("{i:032x}"),
                },
                title: format!("日本語 · Chat {i} with a long title"),
                version: 1,
                updated: i,
                pending: false,
            })
            .collect();
        let first = chat.s.rows[0].chat.clone();
        let last = chat.s.rows[19].chat.clone();
        chat.s
            .drafts
            .insert(Some(first.clone()), "Unsent 日本語".into());
        let draw = |chat: &mut Chat, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 510.),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| chat.draw(ctx),
            )
        };
        for selected in [first.clone(), last, first.clone()] {
            chat.open(Some(selected.clone()));
            for _ in 0..15 {
                draw(&mut chat, vec![]);
            }
            let frame = draw(&mut chat, vec![]);
            let title = &chat
                .s
                .rows
                .iter()
                .find(|r| r.chat == selected)
                .unwrap()
                .title;
            let (rect, clip) = frame
                .shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::Shape::Text(t) if t.galley.text() == title => {
                        Some((t.visual_bounding_rect(), s.clip_rect))
                    }
                    _ => None,
                })
                .unwrap();
            assert!(
                rect.top() < 12. && rect.bottom() < 34.,
                "tab is not at the top: {rect:?}"
            );
            assert!(
                clip.intersects(rect) && rect.center().x > 0. && rect.center().x < width,
                "active tab is off screen: {rect:?} {clip:?}"
            );
            assert!(
                ctx.read_response(chat.draft_widget()).unwrap().rect.left() < 20.,
                "sidebar still consumes history width"
            );
        }
        chat.close_tab(&first);
        assert!(chat.s.closed_tabs.contains(&first));
        assert!(chat.s.active.as_ref() != Some(&first));
        assert_eq!(chat.s.rows.len(), 20);
        chat.open(Some(first.clone()));
        assert!(!chat.s.closed_tabs.contains(&first));
        assert_eq!(chat.s.drafts[&Some(first)], "Unsent 日本語");
        while let Ok((_, request)) = requests.try_recv() {
            assert!(matches!(request, Request::Page { .. }));
        }
    }
}

#[test]
fn composer_grows_from_a_compact_draft_and_keeps_a_borderless_send_target() {
    for (width, height) in [(320., 360.), (390., 640.), (740., 510.)] {
        let ctx = egui::Context::default();
        ctx.set_fonts(crate::app_fonts());
        let (tx, mut requests) = mpsc::channel(8);
        let (_, rx) = mpsc::channel(8);
        let peer = tsunagi::DeviceIdentity::generate().endpoint_id();
        let choice = Choice {
            peer,
            id: "ab".repeat(16),
            label: "Local endpoint with a long display name".into(),
            host: "Desktop with a long device name".into(),
            provider: "http".into(),
            online: true,
            network: None,
            models: vec!["multilingual-model-with-a-long-name".into()],
        };
        let mut chat = Chat {
            client: client::Client {
                tx,
                rx,
                switch: mpsc::channel(1).0,
            },
            s: State {
                profile: Some(peer),
                device: Some(peer),
                connected: true,
                route: format!("{}{}", prefix(&choice), choice.models[0]),
                choices: vec![choice],
                ..Default::default()
            },
        };
        let draft_id = chat.draft_widget();
        let draw = |chat: &mut Chat, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, height),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| chat.draw(ctx),
            )
        };
        // Empty and offline drafts keep the same large target, but cannot send.
        for (connected, text, ready) in [
            (true, "", false),
            (false, "こんにちは", false),
            (true, "こんにちは", true),
        ] {
            chat.s.connected = connected;
            chat.s.drafts.insert(None, text.into());
            // Repeated layout passes must not grow the bottom panel into history.
            for _ in 0..12 {
                draw(&mut chat, vec![]);
            }
            let frame = draw(&mut chat, vec![]);
            let draft = ctx.read_response(draft_id).unwrap().rect;
            assert!(
                draft.height() >= 32. && draft.height() <= 48. && draft.width() >= width - 100.,
                "{draft:?}"
            );
            let send = frame
                .shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::Shape::Text(t) if t.galley.text() == icon::PAPER_PLANE_RIGHT => {
                        Some(t.visual_bounding_rect().center())
                    }
                    _ => None,
                })
                .unwrap();
            let button = egui::Rect::from_center_size(send, egui::vec2(36., 36.));
            // No square fill or outline should surround the glyph, even when enabled.
            assert!(
                !frame
                    .shapes
                    .iter()
                    .any(|s| matches!(&s.shape, egui::Shape::Rect(r)
                if r.rect.contains(send) && r.rect.width() <= 50. && r.rect.height() <= 50.
                && (r.fill != egui::Color32::TRANSPARENT || r.stroke.width > 0.)))
            );
            assert!(button.right() <= width && button.bottom() <= height);
            assert!(draft.right() < button.left());
            let mut model_visible = false;
            for shape in &frame.shapes {
                if let egui::Shape::Text(t) = &shape.shape
                    && t.galley.text().contains("multilingual-model")
                {
                    model_visible = true;
                    assert!(t.visual_bounding_rect().bottom() < draft.top());
                    assert!(draft.top() - t.visual_bounding_rect().bottom() < 65.);
                }
            }
            assert!(model_visible);
            // Click near the edge, well outside the old tiny icon target.
            let pos = button.min + egui::vec2(4., 4.);
            for pressed in [true, false] {
                draw(
                    &mut chat,
                    vec![
                        egui::Event::PointerMoved(pos),
                        egui::Event::PointerButton {
                            pos,
                            button: egui::PointerButton::Primary,
                            pressed,
                            modifiers: Default::default(),
                        },
                    ],
                );
            }
            if ready {
                let (_, Request::Send(sub)) = requests.try_recv().unwrap() else {
                    panic!("expected a send")
                };
                assert_eq!(sub.text, text);
            } else {
                assert!(requests.try_recv().is_err());
            }
        }
        // A pasted document must scroll inside the editor, keeping Stop reachable.
        assert!(matches!(
            requests.try_recv().unwrap().1,
            Request::Page { .. }
        ));
        chat.s.flight = None;
        chat.s.active = None;
        chat.s
            .drafts
            .insert(None, "日本語の長いメッセージ\n".repeat(100));
        draw(&mut chat, vec![]);
        let frame = draw(&mut chat, vec![]);
        let clip = frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text().contains("日本語の長い") => {
                    Some(s.clip_rect)
                }
                _ => None,
            })
            .unwrap();
        assert!(clip.height() <= 170. && clip.top() > height / 2.);
        chat.s.drafts.insert(None, String::new());
        let thread = ChatRef {
            home: peer,
            id: "cd".repeat(16),
        };
        chat.s.active = Some(thread.clone());
        chat.s.page.busy = true;
        chat.s.page.token = Some("reply".into());
        draw(&mut chat, vec![]);
        let frame = draw(&mut chat, vec![]);
        let stop = frame
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.text() == icon::STOP => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap();
        for pressed in [true, false] {
            draw(
                &mut chat,
                vec![
                    egui::Event::PointerMoved(stop),
                    egui::Event::PointerButton {
                        pos: stop,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: Default::default(),
                    },
                ],
            );
        }
        assert!(
            matches!(requests.try_recv().unwrap().1, Request::Stop {chat, token} if chat == thread && token == "reply")
        );
    }
}

#[test]
fn compact_toolbar_keeps_model_and_reported_metrics_on_one_line() {
    use tsunagi_ai::conversation::{Message, TurnStats};
    for width in [320., 740., 1200.] {
        let ctx = egui::Context::default();
        ctx.set_fonts(crate::app_fonts());
        let peer = tsunagi::DeviceIdentity::generate().endpoint_id();
        let choice = Choice {
            peer,
            id: "ab".repeat(16),
            label: "Codex".into(),
            host: "desktop".into(),
            provider: "codex".into(),
            online: true,
            network: None,
            models: vec!["auto".into()],
        };
        let route = format!("{}auto", prefix(&choice));
        let mut chat = Chat {
            client: client::Client {
                tx: mpsc::channel(1).0,
                rx: mpsc::channel(1).1,
                switch: mpsc::channel(1).0,
            },
            s: State {
                profile: Some(peer),
                connected: true,
                choices: vec![choice],
                route: route.clone(),
                page: Page {
                    messages: vec![Message {
                        id: "reply".into(),
                        role: "assistant".into(),
                        content: "Hi".into(),
                        provider: "codex".into(),
                        model: route,
                        error: None,
                        pending: false,
                        notice: None,
                        stats: Some(TurnStats {
                            input_tokens: Some(200),
                            output_tokens: Some(500),
                            elapsed_ms: 3200,
                            first_text_ms: Some(200),
                            characters: 2,
                        }),
                    }],
                    ..Default::default()
                },
                ..Default::default()
            },
        };
        let draw = |chat: &mut Chat, events| {
            ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 510.),
                    )),
                    events,
                    ..Default::default()
                },
                |ctx| chat.draw(ctx),
            )
        };
        let text_rect = |frame: &egui::FullOutput, text: &str| {
            frame.shapes.iter().find_map(|s| {
                if let egui::Shape::Text(t) = &s.shape
                    && t.galley.text().contains(text)
                {
                    Some(t.visual_bounding_rect())
                } else {
                    None
                }
            })
        };
        for _ in 0..3 {
            draw(&mut chat, vec![]);
        }
        let frame = draw(&mut chat, vec![]);
        let model = text_rect(&frame, "Codex").unwrap();
        let metrics = text_rect(&frame, "700 tok · 3.2s").unwrap();
        assert!(model.width() < 100.);
        assert!(model.right() < metrics.left());
        assert!((model.center().y - metrics.center().y).abs() < 8.);
        assert!(metrics.right() < width);
        let draft = ctx.read_response(chat.draft_widget()).unwrap().rect;
        assert!(draft.top() - model.bottom() < 32. && draft.height() <= 48.);
        for pressed in [true, false] {
            draw(
                &mut chat,
                vec![
                    egui::Event::PointerMoved(metrics.center()),
                    egui::Event::PointerButton {
                        pos: metrics.center(),
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: Default::default(),
                    },
                ],
            );
        }
        let details = draw(&mut chat, vec![]);
        assert!(text_rect(&details, "Input tokens").is_some());
        assert!(text_rect(&details, "Output tokens").is_some());
        assert!(text_rect(&details, "First text").is_some());
        ctx.memory_mut(|m| m.close_popup());
        let stats = chat.s.page.messages[0].stats.as_mut().unwrap();
        stats.input_tokens = None;
        stats.output_tokens = None;
        let frame = draw(&mut chat, vec![]);
        assert!(text_rect(&frame, "3.2s").is_some());
        assert!(text_rect(&frame, " tok · ").is_none());
        chat.s.page.messages[0].stats = None;
        let frame = draw(&mut chat, vec![]);
        assert!(text_rect(&frame, "3.2s").is_none());
    }
}

#[test]
fn live_blocks_inherit_the_last_click_and_reopened_history_is_collapsed() {
    let peer = tsunagi::DeviceIdentity::generate().endpoint_id();
    let chat = ChatRef {
        home: peer,
        id: "ab".repeat(16),
    };
    let content = "```rust\n42\n```";
    let msg = |id: &str| tsunagi_ai::conversation::Message {
        id: id.into(),
        role: "assistant".into(),
        provider: "http".into(),
        model: "demo".into(),
        content: content.into(),
        notice: None,
        stats: None,
        error: None,
        pending: false,
    };
    let mut page = Page {
        total: 1,
        messages: vec![msg("old")],
        ..Page::default()
    };
    let mut folds = Folds::default();
    let observe = |folds: &mut Folds, page: &Page| {
        folds.observe(
            page,
            &page
                .messages
                .iter()
                .map(|m| drawing::blocks(&m.content, false))
                .collect::<Vec<_>>(),
        )
    };
    observe(&mut folds, &page);
    assert!(folds.states.values().all(|open| !open));
    let click = |message: &str, open, clock| FoldEvent {
        fold: Fold {
            chat: chat.clone(),
            message: message.into(),
            block: 0,
            open,
        },
        order: (clock, peer),
    };
    folds.received(click("old", true, 1));
    page.messages.push(msg("new"));
    page.total += 1;
    observe(&mut folds, &page);
    assert_eq!(folds.states.get(&("new".into(), 0)), Some(&true));
    folds.received(click("new", false, 2));
    page.messages.push(msg("last"));
    page.total += 1;
    observe(&mut folds, &page);
    assert_eq!(folds.states.get(&("last".into(), 0)), Some(&false));
    folds.received(click("last", true, 3));
    folds.open_view();
    observe(&mut folds, &page);
    assert!(folds.states.values().all(|open| !open) && folds.default_open);
}

#[test]
fn markdown_renders_emphasis_code_and_nested_lists_without_delimiters() {
    let body = markdown::parse("## Тема\n\n1. **Бигль**\n   - `win-lms`\n2. *Готово*");
    let job = body.layout(&egui::Style::default());
    assert!(
        job.text.contains("1. Бигль")
            && job.text.contains("• win-lms")
            && job.text.contains("2. Готово")
    );
    assert!(!job.text.contains(['*', '`', '#']));
    let style = |target: &str| {
        &job.sections
            .iter()
            .find(|s| &job.text[s.byte_range.clone()] == target)
            .unwrap()
            .format
    };
    assert_eq!(
        style("Бигль").font_id.family,
        egui::FontFamily::Name("Bold".into())
    );
    assert_eq!(style("win-lms").font_id.family, egui::FontFamily::Monospace);
    assert!(style("Готово").italics);
}

#[test]
fn home_launcher_fills_the_mobile_and_desktop_row() {
    let ctx = egui::Context::default();
    for (width, os) in [
        (360., egui::os::OperatingSystem::Android),
        (640., egui::os::OperatingSystem::Windows),
    ] {
        ctx.set_os(os);
        let _ = ctx.run(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(width, 420.),
                )),
                ..Default::default()
            },
            |ctx| {
                egui::CentralPanel::default().show(ctx, |ui| {
                    let width = ui.available_width();
                    let r = crate::widgets::airs_launcher(ui, None);
                    assert!((r.rect.width() - width).abs() < 1.);
                    assert!(r.rect.height() <= 38.);
                });
            },
        );
    }
}

#[test]
fn keyboard_edits_preserve_unicode_selection_and_cannot_cross_chats() {
    let (tx, _) = mpsc::channel(8);
    let (_, rx) = mpsc::channel(8);
    let mut chat = Chat {
        client: client::Client {
            tx,
            rx,
            switch: mpsc::channel(1).0,
        },
        s: State {
            focus: true,
            ..Default::default()
        },
    };
    let ctx = egui::Context::default();
    let _ = ctx.run(Default::default(), |ctx| chat.draw(ctx));
    let (id, _, _) = chat.focused_draft(&ctx).unwrap();
    assert!(chat.edit_draft(&ctx, id, "🐶. привет".into(), [9, 3]));
    let _ = ctx.run(Default::default(), |ctx| chat.draw(ctx));
    assert_eq!(chat.focused_draft(&ctx), Some((id, "🐶. привет", [9, 3])));
    assert!(!chat.edit_draft(&ctx, id, "x".into(), [3, 3]));
    chat.open(Some(ChatRef {
        home: tsunagi::DeviceIdentity::generate().endpoint_id(),
        id: "ab".repeat(16),
    }));
    assert!(!chat.edit_draft(&ctx, id, "late".into(), [4, 4]));
    assert_eq!(chat.s.drafts.get(&None).unwrap(), "🐶. привет");
}

#[test]
fn codex_progress_follows_only_the_active_reply_and_clears_on_completion() {
    let (tx, _) = mpsc::channel(8);
    let (updates, rx) = mpsc::channel(8);
    let thread = ChatRef {
        home: tsunagi::DeviceIdentity::generate().endpoint_id(),
        id: "ab".repeat(16),
    };
    let mut chat = Chat {
        client: client::Client {
            tx,
            rx,
            switch: mpsc::channel(1).0,
        },
        s: State {
            active: Some(thread.clone()),
            ..Default::default()
        },
    };
    let msg = tsunagi_ai::conversation::Message {
        id: "reply".into(),
        role: "assistant".into(),
        provider: "codex".into(),
        model: String::new(),
        content: "Вступление.".into(),
        notice: None,
        stats: None,
        error: None,
        pending: false,
    };
    let mut page = Page {
        busy: true,
        token: Some(msg.id.clone()),
        messages: vec![msg],
        total: 1,
        codex_activity: Some(tsunagi_ai::conversation::CodexActivity::Thinking),
        ..Default::default()
    };
    for (busy, waiting, visible) in [
        (true, false, true),
        (true, true, false),
        (false, false, false),
    ] {
        page.version += 1;
        page.busy = busy;
        page.waiting = waiting;
        if !busy {
            page.token = None;
        }
        assert!(
            updates
                .try_send(client::Update::Page(thread.clone(), None, page.clone()))
                .is_ok()
        );
        chat.changes();
        assert_eq!(
            matches!(
                chat.s.blocks[0].last(),
                Some(drawing::Block::Pending("Codex is thinking…"))
            ),
            visible
        );
    }
}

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
    let content = "日本語の例 · Пример\n```python\nreturn \"こんにちは 世界 한국어\"\n```";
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
            stats: None,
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
    for action in [icon::COPY, "Code · python"] {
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
                    .any(|c| matches!(c,egui::OutputCommand::CopyText(t) if t=="return \"こんにちは 世界 한국어\"\n"))
            );
        }
        output = frame(vec![]);
    }
    assert!(
        output.shapes.iter().any(
            |s| matches!(&s.shape,egui::Shape::Text(t) if t.galley.text().contains("こんにちは 世界 한국어"))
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
                stats: None,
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
            stats: None,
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
    assert_eq!(
        switching.try_recv().unwrap(),
        tsunagi::identity::ProfileAction::Select(second.id)
    );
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
            egui::Shape::Text(t) if t.galley.text() == "Delete chat?" => {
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
