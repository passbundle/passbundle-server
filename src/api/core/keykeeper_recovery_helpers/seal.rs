// A backup of DATA_FOLDER must not contain the key that opens these values.
use crate::{
    CONFIG, Error,
    api::ApiResult,
    keykeeper_server_secret::{derive, parse},
};
use data_encoding::BASE64;
use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use std::{
    fs,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};
use zeroize::Zeroizing;

static KEY: OnceLock<Key> = OnceLock::new();
/// Set at start when the key in `RECOVERY_SEAL_KEY_FILE` doesn't open what's
/// stored: helpers are off until the right file is back, and nothing stored
/// is changed (`check_at_start`).
static WRONG_KEY: AtomicBool = AtomicBool::new(false);
pub const OFF: &str = "Helpers aren't set up on this server.";
const LABEL: &[u8] = b"passbundle recovery helper halves v1";

pub struct Key(Zeroizing<[u8; 32]>);

pub fn load(data: &str, path: Option<&str>, server_secret: &[u8]) -> ApiResult<Option<Key>> {
    let Some(path) = path.filter(|path| !path.trim().is_empty()) else {
        return Ok(None);
    };
    let file = fs::canonicalize(path)?;
    if file.starts_with(fs::canonicalize(data)?) {
        err!("RECOVERY_SEAL_KEY_FILE must be outside DATA_FOLDER and its backups.")
    }
    let mut file = fs::File::open(file)?;
    #[cfg(unix)]
    if std::os::unix::fs::MetadataExt::nlink(&file.metadata()?) > 1 {
        err!("RECOVERY_SEAL_KEY_FILE must be a file of its own, not a link to another.")
    }
    let mut bytes = Zeroizing::new(Vec::new());
    std::io::copy(&mut file, &mut *bytes)?;
    let secret =
        parse(&bytes).map_err(|why| Error::new_msg(format!("Can't use RECOVERY_SEAL_KEY_FILE because {why}.")))?;
    if crate::crypto::ct_eq(secret.as_slice(), server_secret) {
        err!("RECOVERY_SEAL_KEY_FILE needs a secret of its own.")
    }
    Ok(Some(Key(derive(secret.as_slice(), LABEL))))
}

pub fn init(server_secret: &[u8]) -> ApiResult<()> {
    if let Some(key) = load(&CONFIG.data_folder(), CONFIG.recovery_seal_key_file().as_deref(), server_secret)? {
        KEY.set(key).map_err(|_| Error::new_msg("The helpers' seal key is already loaded."))?;
    }
    Ok(())
}

#[cfg(test)]
tokio::task_local! { pub static TEST_KEY: Option<&'static Key>; }

pub fn key() -> ApiResult<&'static Key> {
    #[cfg(test)]
    if let Ok(key) = TEST_KEY.try_with(|key| *key) {
        return key.ok_or_else(|| Error::new_msg(OFF));
    }
    if WRONG_KEY.load(Ordering::Relaxed) {
        return Err(Error::new_msg(OFF));
    }
    KEY.get().ok_or_else(|| Error::new_msg(OFF))
}

/// Whether helpers are off because no seal key is set, as against a set key
/// that turned out wrong at start: only then do open requests for help end
/// (the clock's `without_helpers`). A wrong key's requests wait for the
/// right file to come back.
pub fn unset() -> bool {
    #[cfg(test)]
    if let Ok(key) = TEST_KEY.try_with(|key| *key) {
        return key.is_none();
    }
    KEY.get().is_none()
}

/// The key the file holds, before the check at start has said it opens
/// what's stored.
pub fn loaded() -> Option<&'static Key> {
    KEY.get()
}

/// Turns helpers off for this run: the seal key doesn't open what's stored.
pub fn turn_off_wrong_key() {
    WRONG_KEY.store(true, Ordering::Relaxed);
}

#[derive(Clone, Copy)]
pub enum ValueKind {
    Half,
    Approval,
}

impl ValueKind {
    fn aad(self, entry: &str, user: &str) -> Aad<Vec<u8>> {
        let name = match self {
            Self::Half => "half",
            Self::Approval => "approval key",
        };
        Aad::from(format!("recovery helper {name}\0entry {entry}\0user {user}").into_bytes())
    }
    fn len(self) -> usize {
        match self {
            Self::Half => 64,
            Self::Approval => 32,
        }
    }
}

impl Key {
    fn cipher(&self) -> LessSafeKey {
        LessSafeKey::new(UnboundKey::new(&AES_256_GCM, self.0.as_slice()).expect("32-byte AES key"))
    }

    pub fn seal(&self, kind: ValueKind, entry: &str, user: &str, value: &str) -> ApiResult<String> {
        let failed = || Error::new_msg("Couldn't seal the helper's keys.");
        let mut data = Zeroizing::new(BASE64.decode(value.as_bytes()).map_err(|_| failed())?);
        if data.len() != kind.len() {
            return Err(failed());
        }
        let mut nonce = [0; NONCE_LEN];
        SystemRandom::new().fill(&mut nonce).map_err(|_| failed())?;
        self.cipher()
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), kind.aad(entry, user), &mut *data)
            .map_err(|_| failed())?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&data);
        Ok(format!("v2.{}", BASE64.encode(&out)))
    }

    #[allow(dead_code, reason = "Helper request approval and release open these seals")]
    pub fn open(&self, kind: ValueKind, entry: &str, user: &str, sealed: &str) -> Option<Zeroizing<Vec<u8>>> {
        let mut data = Zeroizing::new(BASE64.decode(sealed.strip_prefix("v2.")?.as_bytes()).ok()?);
        if data.len() != NONCE_LEN + kind.len() + AES_256_GCM.tag_len() {
            return None;
        }
        let nonce = Nonce::try_assume_unique_for_key(&data[..NONCE_LEN]).ok()?;
        self.cipher().open_within(nonce, kind.aad(entry, user), &mut data, NONCE_LEN..).ok()?;
        data.truncate(kind.len());
        Some(data)
    }
}

#[cfg(test)]
pub fn for_test(secret: &[u8]) -> Key {
    Key(derive(secret, LABEL))
}
