//! Tray application for managing a running tsunagi agent.
//!
//! A tray icon and menu (Open, Quit) that opens a small window (networks, their
//! peers and addresses, join/leave, per-network active and broadcast switches).
//! There is no window until Open, and closing it leaves the icon. The window
//! is a thin client over the agent's local control socket — the same interface
//! the CLI uses.

// Nothing here is a library.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use tsunagi_ui::about;
mod agent;
mod ai;
mod app;
mod chat;
mod monitor;
mod profiles;
mod webui;
use tsunagi_ui::devices;
mod icon;
use tsunagi_ui::stats;
mod tray;
mod ui;
use tsunagi_ui::vip;
mod watch;

use eframe::egui;

use crate::app::App;

/// The argument that makes this binary the window rather than the tray.
const WINDOW_ARG: &str = "--window";
const TRAY_WINDOW_ARG: &str = "--tray-window";

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn"));
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(filter)
        .try_init();

    // Two processes from one binary. The tray is what stays; the window is
    // started by it and ends when it is closed. A window that merely hides is
    // not something every platform can do — Wayland has no such thing — and a
    // hidden one that stays is worse than none.
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args
        .first()
        .is_some_and(|arg| arg == "--codex-worker" || arg == "--claude-worker")
    {
        let [_, executable] = args.as_slice() else {
            return Err("Expected one CLI executable path".into());
        };
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(tsunagi_ai::cli_worker(
                executable.into(),
                if args[0] == "--claude-worker" {
                    tsunagi_ai::codex_cli::CliKind::Claude
                } else {
                    tsunagi_ai::codex_cli::CliKind::Codex
                },
            ))
            .map_err(Into::into)
    } else if args
        .iter()
        .any(|arg| arg == WINDOW_ARG || arg == TRAY_WINDOW_ARG || arg == "--chat")
    {
        window()
    } else if args.first().is_some_and(|arg| arg == "--webui-supervisor") {
        Err("Start Open WebUI from the active profile in the tray.".into())
    } else {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        runtime.spawn(ai::serve_worker_jobs());
        tray::run()
    }
}

/// Runs the window until it is closed.
fn window() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let handle = runtime.handle().clone();
    if std::env::args_os().any(|arg| arg == "--chat") {
        let options = eframe::NativeOptions {
            viewport: egui::ViewportBuilder::default()
                .with_title("Tsunagi · Чат")
                .with_app_id(icon::APP_ID)
                .with_icon(icon::window())
                .with_inner_size([740., 510.])
                .with_min_inner_size([370., 290.]),
            ..Default::default()
        };
        eframe::run_native(
            "Tsunagi Chat",
            options,
            Box::new(move |cc| Ok(Box::new(chat::Chat::new(cc, &handle)))),
        )?;
        return Ok(());
    }
    if std::env::args_os().any(|arg| arg == WINDOW_ARG) {
        handle.spawn(ai::serve_worker_jobs());
    }

    let options = eframe::NativeOptions {
        // A fixed, small window; the whole layout targets this size.
        viewport: egui::ViewportBuilder::default()
            .with_title("tsunagi")
            .with_app_id(icon::APP_ID)
            .with_icon(icon::window())
            .with_inner_size([288.0, 500.0])
            .with_resizable(false),
        ..Default::default()
    };

    eframe::run_native(
        "tsunagi",
        options,
        Box::new(move |cc| {
            App::new(cc, handle.clone())
                .map(|app| Box::new(app) as Box<dyn eframe::App>)
                .map_err(std::convert::Into::into)
        }),
    )?;

    // The window loop has ended; let the runtime wind down.
    drop(runtime);
    Ok(())
}
