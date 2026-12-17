//! The Android application. Mesh state belongs to one service-owned Rust agent.

#[cfg(any(all(target_os = "android", not(feature = "airs-apk")), test))]
mod chat;
pub mod dns;
mod monitor;
pub mod plan;

#[cfg(any(test, all(target_os = "android", feature = "airs-apk")))]
mod airs_app;
#[cfg(target_os = "android")]
#[cfg(not(feature = "airs-apk"))]
mod android;
#[cfg(all(target_os = "android", feature = "airs-apk"))]
#[path = "android/airs.rs"]
mod android;
mod plugins;
pub mod service;
pub mod settings;
#[cfg(test)]
mod tests;
#[cfg(any(target_os = "android", test))]
mod touch;
#[cfg(unix)]
pub mod tun;
pub mod view;
