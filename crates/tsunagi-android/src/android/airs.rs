//! Client side of the signature-protected Android content provider.
#![allow(unsafe_code)]
mod display;
use crate::{
    airs_app::AirsPhone,
    settings::{Action, IPC_LIMIT, Snapshot},
};
use jni::{
    JNIEnv, JavaVM,
    objects::{GlobalRef, JByteArray, JObject, JValue},
};
use std::sync::{Arc, OnceLock};
use tsunagi::{identity::Profiles, iroh_types::EndpointId};

struct Client {
    runtime: tokio::runtime::Runtime,
    vm: JavaVM,
    bridge: GlobalRef,
}
static CLIENT: OnceLock<Arc<Client>> = OnceLock::new();

#[unsafe(no_mangle)]
extern "system" fn Java_cy_hexor_tsunagi_Native_attach(
    mut env: JNIEnv,
    _: JObject,
    bridge: JObject,
) {
    if CLIENT.get().is_some() {
        return;
    }
    let client = (|| {
        Some(Client {
            vm: env.get_java_vm().ok()?,
            bridge: env.new_global_ref(bridge).ok()?,
            runtime: tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .ok()?,
        })
    })();
    if let Some(client) = client {
        let _ = CLIENT.set(Arc::new(client));
    } else {
        let _ = env.throw_new("java/lang/IllegalStateException", "Unable to start Airs");
    }
}

#[derive(Clone)]
struct Host(Arc<Client>);
impl Host {
    async fn request(&self, action: Action) -> Result<Snapshot, String> {
        let client = self.0.clone();
        tokio::task::spawn_blocking(move || {
            let input = zeroize::Zeroizing::new(
                serde_json::to_vec(&action).map_err(|_| "Invalid Airs action")?,
            );
            if input.len() > IPC_LIMIT {
                return Err("Airs request too large".into());
            }
            let mut env = client
                .vm
                .attach_current_thread()
                .map_err(|_| "Android unavailable")?;
            let result = env.with_local_frame(5, |env| -> jni::errors::Result<_> {
                let bytes = env.byte_array_from_slice(&input)?;
                let response = env
                    .call_method(
                        &client.bridge,
                        "request",
                        "([B)[B",
                        &[JValue::Object(&bytes)],
                    )?
                    .l()?;
                if response.is_null() {
                    return Ok(None);
                }
                env.convert_byte_array(JByteArray::from(response)).map(Some)
            });
            if env.exception_check().unwrap_or(false) {
                let _ = env.exception_clear();
            }
            let reply = zeroize::Zeroizing::new(
                result
                    .ok()
                    .flatten()
                    .ok_or("Open Tsunagi and enable Airs")?,
            );
            match reply.split_first() {
                Some((1, body)) if body.len() <= IPC_LIMIT => {
                    serde_json::from_slice(body).map_err(|_| "Invalid Airs response".to_string())
                }
                Some((0, message)) => Err(String::from_utf8_lossy(message).into_owned()),
                _ => Err("Incompatible Tsunagi version".into()),
            }
        })
        .await
        .map_err(|_| "Airs connection stopped")?
    }
}

impl tsunagi_ui::chat::Host for Host {
    async fn connect(&self) -> Result<(Profiles, tsunagi_ai::Snapshot), String> {
        let data = self.request(Action::Workspace).await?;
        Ok((data.profiles, data.ai))
    }
    async fn profiles(&self) -> Result<Profiles, String> {
        Ok(self.request(Action::Refresh).await?.profiles)
    }
    async fn switch(&self, _: EndpointId) -> Result<(), String> {
        Err("Profile switching is unavailable on Android".into())
    }
}

fn poll(ui: &mut AirsPhone, ctx: &egui::Context) {
    let Some(client) = CLIENT.get() else { return };
    ui.settings.poll(|action| {
        let host = Host(client.clone());
        let (tx, rx) = tokio::sync::oneshot::channel();
        client.runtime.spawn(async move {
            let _ = tx.send(host.request(action).await);
        });
        rx
    });
    if ui.wants_chat() {
        ui.chat = Some(tsunagi_ui::chat::Chat::new(
            ctx,
            client.runtime.handle(),
            Host(client.clone()),
        ));
    }
}
