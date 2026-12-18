//! Proof of possession of the per-launch key. Bind replies to the exact
//! request, profile and port. The login token never travels in clear here.
use ring::{
    aead, hmac,
    rand::{SecureRandom, SystemRandom},
};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

// Kept under the supervised profile, outside Immich's library and the
// public address file. The owner lock serializes first use across trays.
pub(super) fn preview_identity(
    dir: &std::path::Path,
) -> std::io::Result<(Zeroizing<[u8; 32]>, [u8; 32])> {
    let key = preview_key(dir)?;
    let library = *load_or_create(&dir.join("library.id"))?;
    Ok((key, library))
}

pub(super) fn preview_key(dir: &std::path::Path) -> std::io::Result<Zeroizing<[u8; 32]>> {
    load_or_create(&dir.join("preview.key"))
}

fn load_or_create(path: &std::path::Path) -> std::io::Result<Zeroizing<[u8; 32]>> {
    use std::fs::{File, OpenOptions};
    use std::io::{Error, ErrorKind, Read, Write};
    match File::open(path) {
        Ok(mut file) => {
            if file.metadata()?.len() != 32 {
                return Err(ErrorKind::InvalidData.into());
            }
            let mut key = Zeroizing::new([0; 32]);
            file.read_exact(&mut *key)?;
            Ok(key)
        }
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let key = secret().ok_or_else(|| Error::other("No preview identity"))?;
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut file = opts.open(path)?;
            file.write_all(&*key)?;
            file.sync_all()?;
            Ok(key)
        }
        Err(err) => Err(err),
    }
}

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
