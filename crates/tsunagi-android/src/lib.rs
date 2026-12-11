//! The Android application. Mesh state belongs to one service-owned Rust agent.

#[cfg(any(target_os = "android", test))]
mod chat;
pub mod dns;
mod monitor;
pub mod plan;

#[cfg(target_os = "android")]
mod android;
pub mod service;
pub mod settings;
#[cfg(test)]
mod tests;
#[cfg(any(target_os = "android", test))]
mod touch;
#[cfg(unix)]
pub mod tun;
pub mod view;
