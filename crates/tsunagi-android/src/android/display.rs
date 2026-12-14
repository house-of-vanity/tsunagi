//! Android owns the GLES surface, keyboard and clipboard. egui owns the widgets.
use crate::{
    touch::TouchInput,
    view::{Phone, SystemAction},
};
use egui::{Event, ImeEvent, Key, Modifiers, Pos2, TouchPhase};
use egui_glow::{Painter, glow};
use jni::{
    JNIEnv,
    objects::{JObject, JString, JValue},
    sys::{jboolean, jfloat, jint, jlong},
};
use std::{
    cell::RefCell,
    ffi::{c_char, c_void},
    sync::Arc,
    time::Instant,
};

#[link(name = "EGL")]
unsafe extern "C" {
    fn eglGetProcAddress(name: *const c_char) -> *const c_void;
}

struct Display {
    painter: Painter,
    ctx: egui::Context,
    ui: Phone,
    events: Vec<Event>,
    touch: TouchInput,
    start: Instant,
    ime: i32,
    draft_session: jlong,
    draft: Option<(egui::Id, String, [usize; 2])>,
    exit_active: bool,
}
thread_local! { static DISPLAY: RefCell<Option<Display>> = const {RefCell::new(None)}; }

fn with_display<T: Default>(f: impl FnOnce(&mut Display) -> T) -> T {
    DISPLAY.with_borrow_mut(|d| d.as_mut().map(f).unwrap_or_default())
}

#[unsafe(no_mangle)]
extern "system" fn Java_cy_hexor_tsunagi_Native_pauseTraffic(_: JNIEnv, _: JObject) {
    with_display(|d| d.ui.pause_monitor());
}
#[unsafe(no_mangle)]
extern "system" fn Java_cy_hexor_tsunagi_Native_surface(
    mut env: JNIEnv,
    _: JObject,
    cache: JString,
) {
    // SAFETY: GLSurfaceView invokes this callback on the GL thread with its ES3 context current.
    let gl = unsafe {
        glow::Context::from_loader_function_cstr(|name| eglGetProcAddress(name.as_ptr()))
    };
    let Ok(painter) = Painter::new(Arc::new(gl), "", None, false) else {
        let _ = env.throw_new(
            "java/lang/IllegalStateException",
            "Could not initialise OpenGL ES",
        );
        return;
    };
    let ctx = egui::Context::default();
    crate::view::configure(&ctx);
    let cache = env.get_string(&cache).ok().map(String::from);
    DISPLAY.with_borrow_mut(|d| {
        // If Android discarded the old EGL context, its GPU resources are already gone.
        let draft_session = d.as_ref().map_or(0, |old| old.draft_session);
        let mut ui = d
            .take()
            .map(|old| {
                // A rotation can recreate EGL. Keep expanded peers and scroll positions
                // while the new context uploads its own font atlas.
                let data = old.ctx.data_mut(std::mem::take);
                ctx.data_mut(|current| *current = data);
                old.ui
            })
            .unwrap_or_default();
        if let Some(cache) = cache {
            ui.set_cache_dir(cache.into());
        }
        *d = Some(Display {
            painter,
            ctx,
            ui,
            events: Vec::new(),
            touch: TouchInput::default(),
            start: Instant::now(),
            ime: -1,
            draft_session,
            draft: None,
            exit_active: false,
        });
    });
}
#[unsafe(no_mangle)]
extern "system" fn Java_cy_hexor_tsunagi_Native_draw(
    mut env: JNIEnv,
    _: JObject,
    host: JObject,
    w: jint,
    h: jint,
    scale: jfloat,
    service_started: jboolean,
    landscape: jboolean,
) -> jlong {
    with_display(|d| {
        tsunagi_ui::widgets::set_landscape(&d.ctx, landscape != 0);
        let size = egui::vec2(w as f32, h as f32) / scale;
        let mut input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(Pos2::ZERO, size)),
            events: d.touch.take_frame(&mut d.events),
            time: Some(d.start.elapsed().as_secs_f64()),
            ..Default::default()
        };
        if let Some(info) = input.viewports.get_mut(&egui::ViewportId::ROOT) {
            info.native_pixels_per_point = Some(scale);
        }
        let mut action = None;
        let state = match super::status() {
            crate::service::State::Off if service_started != 0 => crate::service::State::Starting,
            state => state,
        };
        let exit_active = matches!(&state, crate::service::State::Ready(report, _) if report.networks.iter().any(|n| n.active && n.exit.via.is_some()));
        if exit_active && !d.exit_active {
            let _ = env.call_method(&host, "requestExitNotifications", "()V", &[]);
        }
        d.exit_active = exit_active;
        let gateway = super::current()
            .as_ref()
            .and_then(|s| s.chat.borrow().clone());
        if let Some(Ok(gateway)) = &gateway {
            d.ui.poll_settings(|action| gateway.settings(action));
        } else if let Some(Err(error)) = &gateway {
            d.ui.error(error.clone());
        }
        if d.ui.needs_chat()
            && let Some(ready) = &gateway
        {
            d.ui.attach_chat(&d.ctx, ready.as_ref());
        }
        let output = d.ctx.run(input, |ctx| {
            if !d.events.is_empty() {
                ctx.request_repaint();
            }
            action = d.ui.draw(ctx, &state, super::send).or(action);
        });
        d.ui.poll_monitor(|| super::submit(crate::service::Request::WatchTraffic));
        if matches!(state, crate::service::State::Ready(..)) {
            d.ui.poll_group(super::submit);
        }
        if let Some(action) = action {
            let method = match action {
                SystemAction::Start => "startAgent",
                SystemAction::Stop => "stopAgent",
                SystemAction::Restart => "restartAgent",
                SystemAction::PasteSecret => "pasteSecret",
                SystemAction::PastePair => "pastePair",
                SystemAction::ScanPair => "scanPair",
                SystemAction::Finish => "closeScreen",
            };
            let _ = env.call_method(&host, method, "()V", &[]);
        }
        if let Some(secret) = d.ui.take_copied_secret()
            && let Ok(text) = env.new_string(secret.as_str())
        {
            let _ = env.call_method(
                &host,
                "copySecret",
                "(Ljava/lang/String;)V",
                &[JValue::Object(&text)],
            );
        }
        for command in output.platform_output.commands {
            let (method, value) = match command {
                egui::OutputCommand::CopyText(text) => ("copyText", text),
                egui::OutputCommand::OpenUrl(url) => ("openUrl", url.url),
                _ => continue,
            };
            if let Ok(text) = env.new_string(value) {
                let _ = env.call_method(
                    &host,
                    method,
                    "(Ljava/lang/String;)V",
                    &[JValue::Object(&text)],
                );
            }
        }
        let draft =
            d.ui.active_chat()
                .and_then(|chat| chat.focused_draft(&d.ctx));
        let ime = if output.platform_output.ime.is_none() {
            0
        } else if let Some((id, value, selection)) = draft {
            // External edits (touch selection, hardware keys, send, switching chat)
            // invalidate the keyboard's snapshot. Its own edits are already mirrored.
            if d.draft.as_ref().is_none_or(|(old, text, range)| {
                (*old, text.as_str(), *range) != (id, value, selection)
            }) && let Ok(text) = env.new_string(value)
            {
                d.draft_session = d.draft_session.wrapping_add(1);
                let _ = env.call_method(
                    &host,
                    "draftKeyboard",
                    "(JLjava/lang/String;III)V",
                    &[
                        JValue::Long(d.draft_session),
                        JValue::Object(&text),
                        JValue::Int(selection[0] as i32),
                        JValue::Int(selection[1] as i32),
                        JValue::Int(tsunagi::config::CHAT_INPUT_BYTES as i32),
                    ],
                );
                d.draft = Some((id, value.to_owned(), selection));
            }
            3
        } else if d.ui.secret_focused(&d.ctx) {
            2
        } else {
            1
        };
        if ime != d.ime {
            d.ime = ime;
            if ime != 3 {
                d.draft = None;
                let _ = env.call_method(&host, "keyboard", "(I)V", &[JValue::Int(ime)]);
            }
        }
        let ppp = output.pixels_per_point;
        let primitives = d.ctx.tessellate(output.shapes, ppp);
        let pixels = [w as u32, h as u32];
        d.painter.clear(pixels, [0.1, 0.1, 0.1, 1.0]);
        d.painter
            .paint_and_update_textures(pixels, ppp, &primitives, &output.textures_delta);
        output
            .viewport_output
            .get(&egui::ViewportId::ROOT)
            .map_or(1000, |v| {
                v.repaint_delay.as_millis().clamp(16, 1000) as jlong
            })
    })
}
#[unsafe(no_mangle)]
extern "system" fn Java_cy_hexor_tsunagi_Native_editDraft(
    mut env: JNIEnv,
    _: JObject,
    session: jlong,
    value: JString,
    anchor: jint,
    caret: jint,
) {
    with_display(|d| {
        let Some((id, text, range)) = d.draft.as_mut() else {
            return;
        };
        if session != d.draft_session {
            return;
        }
        let Ok(value) = env.get_string(&value) else {
            return;
        };
        let value = String::from(value);
        let selection = [anchor as usize, caret as usize];
        if d.ui
            .active_chat()
            .is_some_and(|chat| chat.edit_draft(&d.ctx, *id, value.clone(), selection))
        {
            *text = value;
            *range = selection;
        }
    });
}
#[unsafe(no_mangle)]
extern "system" fn Java_cy_hexor_tsunagi_Native_touch(
    _: JNIEnv,
    _: JObject,
    action: jint,
    id: jint,
    x: jfloat,
    y: jfloat,
) {
    with_display(|d| {
        let pos = egui::pos2(x, y);
        let phase = match action {
            0 => TouchPhase::Start,
            1 => TouchPhase::Move,
            2 => TouchPhase::End,
            _ => TouchPhase::Cancel,
        };
        d.touch.push(&mut d.events, phase, id, pos);
    });
}
#[unsafe(no_mangle)]
extern "system" fn Java_cy_hexor_tsunagi_Native_input(
    mut env: JNIEnv,
    _: JObject,
    kind: jint,
    value: JString,
) {
    let Ok(text) = env.get_string(&value) else {
        return;
    };
    let text = String::from(text);
    with_display(|d| match kind {
        0 => d.events.push(Event::Text(text)),
        1 => d.events.push(Event::Ime(ImeEvent::Enabled)),
        2 => d.events.push(Event::Ime(ImeEvent::Preedit(text))),
        3 => {
            d.events.push(Event::Ime(ImeEvent::Commit(text)));
            d.events.push(Event::Ime(ImeEvent::Disabled));
        }
        4 => d.ui.paste_secret(text),
        5 => d.ui.error(text),
        6 => d.ui.request_exit_picker(),
        7 => d.ui.pairing_input(&text),
        _ => {}
    });
}
#[unsafe(no_mangle)]
extern "system" fn Java_cy_hexor_tsunagi_Native_key(_: JNIEnv, _: JObject, key: jint) {
    let key = match key {
        67 => Key::Backspace,
        112 => Key::Delete,
        66 => Key::Enter,
        21 => Key::ArrowLeft,
        22 => Key::ArrowRight,
        61 => Key::Tab,
        _ => return,
    };
    with_display(|d| {
        for pressed in [true, false] {
            d.events.push(Event::Key {
                key,
                physical_key: None,
                pressed,
                repeat: false,
                modifiers: Modifiers::NONE,
            });
        }
    });
}
#[unsafe(no_mangle)]
extern "system" fn Java_cy_hexor_tsunagi_Native_back(mut env: JNIEnv, _: JObject, host: JObject) {
    with_display(|d| {
        if d.ui.back() == Some(SystemAction::Finish) {
            let _ = env.call_method(&host, "closeScreen", "()V", &[]);
        }
    });
}
