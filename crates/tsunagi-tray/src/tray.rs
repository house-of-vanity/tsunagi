//! The tray: the icon, its menu, and starting the window.
//!
//! This is the process that stays. It holds no window and no GUI toolkit of
//! its own; choosing Open starts this same binary again as the window, which
//! is a perfectly ordinary program that ends when it is closed.

use std::process::{Child, Command};
use std::sync::{Arc, Mutex};

use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{TrayIcon, TrayIconBuilder};

use crate::icon;
use crate::watch::{self, Health};

pub(crate) fn background(cmd: &mut std::process::Command) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x08000000);
    }
    #[cfg(not(windows))]
    let _ = cmd;
}
fn read_requests(pipe: impl std::io::Read, open_chat: impl Fn()) {
    use std::io::{BufRead, BufReader, Read};
    let mut pipe = BufReader::new(pipe);
    loop {
        let mut line = String::new();
        if (&mut pipe).take(160).read_line(&mut line).is_err() || !line.ends_with('\n') {
            break;
        }
        if line.trim_end() == "chat-open" {
            open_chat();
        }
    }
}

/// The window process, when there is one.
#[derive(Default)]
struct Window {
    child: Mutex<Option<Child>>,
}

impl Window {
    /// Starts the window unless one is already open.
    ///
    /// Raising an existing one is not something a process can ask for on
    /// every platform, so choosing Open while it is open does nothing.
    fn open(&self, chat: Option<Arc<Window>>) {
        let mut slot = self.child.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(child) = slot.as_mut() {
            match child.try_wait() {
                Ok(None) => return,
                _ => *slot = None,
            }
        }
        let started = std::env::current_exe()
            .map_err(|err| err.to_string())
            .and_then(|exe| {
                let mut cmd = Command::new(exe);
                background(&mut cmd);
                cmd.arg(if chat.is_some() {
                    crate::TRAY_WINDOW_ARG
                } else {
                    "--chat"
                })
                .stdout(std::process::Stdio::piped())
                .spawn()
                .map_err(|err| err.to_string())
            });
        match started {
            Ok(mut child) => {
                if let (Some(pipe), Some(chat)) = (child.stdout.take(), chat) {
                    std::thread::spawn(move || read_requests(pipe, || chat.open(None)));
                }
                *slot = Some(child);
            }
            Err(err) => eprintln!("cannot open the window: {err}"),
        }
    }

    /// Closes the window if it is open.
    fn close(&self) {
        let mut slot = self.child.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(mut child) = slot.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// A built tray icon and the ids of its menu items.
struct Built {
    icon: TrayIcon,
    open: MenuId,
    chat: MenuId,
    quit: MenuId,
}

fn build() -> Result<Built, String> {
    let open = MenuItem::new("Open tsunagi", true, None);
    let chat = MenuItem::new("Airs", true, None);
    let quit = MenuItem::new("Quit", true, None);
    let menu = Menu::new();
    menu.append(&chat).map_err(|err| err.to_string())?;
    menu.append(&open).map_err(|err| err.to_string())?;
    menu.append(&PredefinedMenuItem::separator())
        .map_err(|err| err.to_string())?;
    menu.append(&quit).map_err(|err| err.to_string())?;

    let icon = TrayIconBuilder::new()
        .with_tooltip(Health::Disconnected.label())
        .with_menu(Box::new(menu))
        .with_icon(icon::tray(Health::Disconnected).ok_or("cannot draw the tray icon")?)
        .build()
        .map_err(|err| err.to_string())?;
    Ok(Built {
        icon,
        open: open.id().clone(),
        chat: chat.id().clone(),
        quit: quit.id().clone(),
    })
}

/// [`build`], with a missing indicator library reported instead of panicking.
///
/// The library is loaded on first use, and its binding panics when it is not
/// installed, which reads as a bug in this program rather than a package that
/// is not there.
#[cfg(target_os = "linux")]
fn build_checked() -> Result<Built, String> {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let built = std::panic::catch_unwind(std::panic::AssertUnwindSafe(build));
    std::panic::set_hook(hook);
    built.unwrap_or_else(|_| {
        Err(
            "the tray needs libayatana-appindicator (Arch: libayatana-appindicator, \
             Debian/Ubuntu: libayatana-appindicator3-1), which is not installed"
                .to_string(),
        )
    })
}

/// Shows a state on the icon, if it is a different one than is showing.
fn show(icon: &TrayIcon, shown: &mut Option<Health>, health: Health) {
    if *shown == Some(health) {
        return;
    }
    *shown = Some(health);
    let _ = icon.set_icon(icon::tray(health));
    let _ = icon.set_tooltip(Some(health.label()));
}

/// Acts on menu choices as the platform's loop delivers them.
fn handle_menu(built: &Built, window: Arc<Window>) {
    let chat = Arc::new(Window::default());
    let chat_menu = built.chat.clone();
    // A desktop launcher may request the same owned window as the Open menu.
    if std::env::args_os().any(|arg| arg == "--open") {
        window.open(Some(chat.clone()));
    }
    let (open, quit) = (built.open.clone(), built.quit.clone());
    MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
        if event.id == open {
            window.open(Some(chat.clone()));
        } else if event.id == chat_menu {
            chat.open(None);
        } else if event.id == quit {
            chat.close();
            window.close();
            std::process::exit(0);
        }
    }));
}

pub(crate) fn open_chat() -> Result<(), String> {
    if std::env::args_os().any(|a| a == crate::TRAY_WINDOW_ARG) {
        use std::io::Write;
        writeln!(std::io::stdout().lock(), "chat-open").map_err(|e| e.to_string())
    } else {
        static CHAT: std::sync::OnceLock<Window> = std::sync::OnceLock::new();
        CHAT.get_or_init(Window::default).open(None);
        Ok(())
    }
}

/// Shows the icon and runs until Quit.
///
/// Linux: the tray needs GTK, which nothing else here initialises, so this
/// thread does and runs its main loop.
#[cfg(target_os = "linux")]
pub(crate) fn run() -> Result<(), Box<dyn std::error::Error>> {
    gtk::init().map_err(|err| format!("cannot initialise GTK: {err}"))?;
    let built = build_checked()?;
    handle_menu(
        &built,
        Arc::new(Window {
            child: Mutex::new(None),
        }),
    );

    // The icon belongs to this thread, so the answers come to it: the poller
    // queues them and the loop here takes them off once a second.
    let (tx, rx) = std::sync::mpsc::channel();
    watch::spawn(move |health| {
        let _ = tx.send(health);
    });
    let icon = built.icon;
    let mut shown = None;
    gtk::glib::timeout_add_seconds_local(1, move || {
        while let Ok(health) = rx.try_recv() {
            show(&icon, &mut shown, health);
        }
        gtk::glib::ControlFlow::Continue
    });
    gtk::main();
    Ok(())
}

/// Shows the icon and runs until Quit.
///
/// Windows and macOS: the icon needs an event loop on the main thread to be
/// served, and macOS wants it created once that loop is running. There are no
/// windows in it; it exists to be pumped.
#[cfg(not(target_os = "linux"))]
pub(crate) fn run() -> Result<(), Box<dyn std::error::Error>> {
    use winit::application::ApplicationHandler;
    use winit::event::WindowEvent;
    use winit::event_loop::{ActiveEventLoop, EventLoop};
    use winit::window::WindowId;

    struct Pump {
        window: Arc<Window>,
        icon: Option<TrayIcon>,
        shown: Option<Health>,
    }

    impl ApplicationHandler<Health> for Pump {
        fn user_event(&mut self, _event_loop: &ActiveEventLoop, health: Health) {
            if let Some(icon) = &self.icon {
                show(icon, &mut self.shown, health);
            }
        }

        fn resumed(&mut self, _event_loop: &ActiveEventLoop) {
            if self.icon.is_some() {
                return;
            }
            match build() {
                Ok(built) => {
                    handle_menu(&built, Arc::clone(&self.window));
                    self.icon = Some(built.icon);
                }
                Err(err) => {
                    eprintln!("cannot create the tray icon: {err}");
                    std::process::exit(1);
                }
            }
        }

        fn window_event(&mut self, _: &ActiveEventLoop, _: WindowId, _: WindowEvent) {}
    }

    let mut builder = EventLoop::<Health>::with_user_event();
    // macOS: live in the menu bar with no Dock icon.
    #[cfg(target_os = "macos")]
    {
        use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS};
        builder.with_activation_policy(ActivationPolicy::Accessory);
    }
    let event_loop = builder.build()?;
    let proxy = event_loop.create_proxy();
    watch::spawn(move |health| {
        let _ = proxy.send_event(health);
    });
    let mut pump = Pump {
        window: Arc::new(Window {
            child: Mutex::new(None),
        }),
        icon: None,
        shown: None,
    };
    event_loop.run_app(&mut pump)?;
    Ok(())
}
