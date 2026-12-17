//! Proof of possession of the per-launch key. Bind replies to the exact
//! request, profile and port. The login token never travels in clear here.
use ring::{
    aead, hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub(super) fn secret() -> Option<Zeroizing<[u8; 32]>> {
    let mut value = Zeroizing::new([0; 32]);
    SystemRandom::new().fill(&mut value[..]).ok()?;
    Some(value)
}

pub(super) struct Request {
    pub json: Vec<u8>,
    key: aead::LessSafeKey,
}
impl Request {
    pub fn new(key: &[u8; 32], profile: [u8; 32], port: u16, kind: &str) -> Option<Self> {
        let nonce = hex::encode(&secret()?[..]);
        let at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_millis() as u64;
        let message = format!(
            "renshi.v1\n{}\n{port}\n{kind}\n{at}\n{nonce}",
            hex::encode(profile)
        );
        let key = hmac::Key::new(hmac::HMAC_SHA256, key);
        let proof = hex::encode(hmac::sign(&key, message.as_bytes()));
        let reply = hmac::sign(&key, format!("reply\n{message}").as_bytes());
        let reply = aead::UnboundKey::new(&aead::AES_256_GCM, reply.as_ref()).ok()?;
        let json = serde_json::to_vec(
            &serde_json::json!({ "kind":kind,"at":at,"nonce":nonce,"proof":proof }),
        )
        .ok()?;
        Some(Self {
            json,
            key: aead::LessSafeKey::new(reply),
        })
    }

    pub fn open(&self, hex_data: &str) -> Option<Zeroizing<String>> {
        if !(58..=16440).contains(&hex_data.len()) {
            return None;
        }
        let mut data = Zeroizing::new(hex::decode(hex_data).ok()?);
        let (iv, encrypted) = data.split_at_mut(12);
        let nonce = aead::Nonce::try_assume_unique_for_key(iv).ok()?;
        let clear = self
            .key
            .open_in_place(nonce, aead::Aad::empty(), encrypted)
            .ok()?;
        if clear.is_empty() || !clear.iter().all(u8::is_ascii_graphic) {
            return None;
        }
        Some(Zeroizing::new(std::str::from_utf8(clear).ok()?.to_owned()))
    }
}

pub(super) async fn login(
    key: &[u8; 32],
    profile: [u8; 32],
    port: u16,
    kind: &str,
) -> Option<Zeroizing<String>> {
    let mut req = Request::new(key, profile, port, kind)?;
    let result = super::http(
        port,
        "/api/auth/renshi",
        Some(std::mem::take(&mut req.json)),
    )
    .await?;
    req.open(result["sealed"].as_str()?)
}
