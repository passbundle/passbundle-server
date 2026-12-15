// Keykeeper: a destination's secrets at rest. A webhook's URL (collectors
// often put their token in it, as Azure Logic Apps and Sumo Logic do), its
// signing secret, an extra header's value, and a Sentinel app's client secret
// are sent or used by the server, so they can't be hashed. They're encrypted
// with AES-256-GCM under a key derived from the server's secret
// (keykeeper_server_secret: HKDF-SHA256 over a label of this feature's own),
// which lives beside the RSA key (in the data folder or its bucket), never in
// the database, so a copy of the database, such as a backup kept at another
// company, doesn't reveal them. Each ciphertext is "v2." and the base64 of a
// nonce, the ciphertext, and its tag, bound to its destination's id, owner,
// and kind, so it can't be moved to another destination. A "v1." one, sealed
// under a key from the RSA key before December 2026, is refused by its
// prefix, as is anything under another secret: the destination pauses until
// someone enters its secrets again. Plaintexts are wiped from memory when
// they're dropped, as far as this code holds them (best effort: see DESIGN).
// Test vectors: docs/vectors/server-secrets-v2.json in the meta repo (a copy
// is in src/vectors here), made with Node's crypto alone.
// See DESIGN.md, "Sending events to security tools", "The server's secret".

use std::sync::OnceLock;

use ring::{
    aead::{AES_256_GCM, Aad, LessSafeKey, NONCE_LEN, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use zeroize::{Zeroize, Zeroizing};

static KEY: OnceLock<Zeroizing<[u8; 32]>> = OnceLock::new();

const PREFIX: &str = "v2.";
const LABEL: &[u8] = b"passbundle event streaming secrets v1";

/// The key for the secrets: HKDF-SHA256 of the server's secret over this
/// feature's label (keykeeper_server_secret).
pub fn derive_key(server_secret: &[u8]) -> Zeroizing<[u8; 32]> {
    derive_key_for(LABEL, server_secret)
}

/// `derive_key` over another feature's label. Each feature that keeps its
/// secrets with this module has a label of its own, so a key of its own, and
/// what one seals can't be opened as another's: single sign-on's client
/// secrets (keykeeper_sso::secret) and install command tokens use it.
pub fn derive_key_for(label: &[u8], server_secret: &[u8]) -> Zeroizing<[u8; 32]> {
    crate::keykeeper_server_secret::derive(server_secret, label)
}

/// Derives and keeps the key. Called once at startup, by auth::initialize_keys.
pub fn init(server_secret: &[u8]) {
    // A second call (tests) keeps the first key.
    drop(KEY.set(derive_key(server_secret)));
}

/// What a ciphertext is bound to: the destination, whose it is (an
/// organization's or an MSP's id), and its kind.
pub struct Binding<'a> {
    pub id: &'a str,
    pub owner: &'a str,
    pub kind: &'a str,
}

impl Binding<'_> {
    fn aad(&self) -> Vec<u8> {
        format!("event destination {}\u{0}owner {}\u{0}kind {}", self.id, self.owner, self.kind).into_bytes()
    }
}

fn aead_key(bytes: &[u8; 32]) -> Result<LessSafeKey, String> {
    let unbound = UnboundKey::new(&AES_256_GCM, bytes).map_err(|_| "Bad key")?;
    Ok(LessSafeKey::new(unbound))
}

fn server_key() -> Result<&'static [u8; 32], String> {
    KEY.get().map(|k| &**k).ok_or_else(|| "The server's keys aren't loaded yet".to_owned())
}

/// Encrypts a destination's secrets (JSON) for the database.
pub fn seal(binding: &Binding<'_>, plaintext: &str) -> Result<String, String> {
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new().fill(&mut nonce).map_err(|_| "No randomness")?;
    seal_with(server_key()?, nonce, binding, plaintext)
}

/// `seal` with a given key and nonce: "v2." and base64 of the nonce, the
/// ciphertext, and the tag. The nonce must never repeat under one key; only
/// `seal` (random nonces) and the test vectors call this.
pub fn seal_with(
    key: &[u8; 32],
    nonce: [u8; NONCE_LEN],
    binding: &Binding<'_>,
    plaintext: &str,
) -> Result<String, String> {
    seal_aad_with(key, nonce, &binding.aad(), plaintext)
}

/// `seal_with` over associated data of the caller's own, for another
/// feature's secrets under its own key (`derive_key_for`): single sign-on's
/// client secrets (keykeeper_sso::secret).
pub fn seal_aad_with(key: &[u8; 32], nonce: [u8; NONCE_LEN], aad: &[u8], plaintext: &str) -> Result<String, String> {
    let key = aead_key(key)?;
    let mut data = Zeroizing::new(plaintext.as_bytes().to_vec());
    key.seal_in_place_append_tag(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut *data)
        .map_err(|_| "Couldn't encrypt")?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&data);
    Ok(format!("{PREFIX}{}", data_encoding::BASE64.encode(&out)))
}

/// Decrypts what `seal` made for this destination, or says why it can't.
pub fn open(binding: &Binding<'_>, sealed: &str) -> Result<Zeroizing<String>, String> {
    open_with(server_key()?, binding, sealed)
}

/// `open` with a given key.
pub fn open_with(key: &[u8; 32], binding: &Binding<'_>, sealed: &str) -> Result<Zeroizing<String>, String> {
    const CANT: &str = "This server can't read the destination's secrets anymore (its keys changed). Enter them again.";
    open_aad_with(key, &binding.aad(), sealed).ok_or_else(|| CANT.to_owned())
}

/// `open_with` over associated data of the caller's own (`seal_aad_with`):
/// nothing if it doesn't open.
pub fn open_aad_with(key: &[u8; 32], aad: &[u8], sealed: &str) -> Option<Zeroizing<String>> {
    let key = aead_key(key).ok()?;
    let bytes = sealed
        .strip_prefix(PREFIX)
        .or_else(|| sealed.strip_prefix("v1."))
        .and_then(|b| data_encoding::BASE64.decode(b.as_bytes()).ok())?;
    if bytes.len() < NONCE_LEN {
        return None;
    }
    let (nonce, data) = bytes.split_at(NONCE_LEN);
    let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
    let mut data = Zeroizing::new(data.to_vec());
    let plain = key.open_in_place(nonce, Aad::from(aad), &mut data).ok()?;
    match String::from_utf8(plain.to_vec()) {
        Ok(text) => Some(Zeroizing::new(text)),
        Err(e) => {
            e.into_bytes().zeroize();
            None
        }
    }
}

/// Random bytes, for signing secrets and event ids.
pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0u8; N];
    SystemRandom::new().fill(&mut bytes).expect("system randomness");
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("../vectors/server-secrets-v2.json")).unwrap()
    }

    fn binding_of(b: &serde_json::Value) -> Binding<'_> {
        Binding {
            id: b["id"].as_str().unwrap(),
            owner: b["owner"].as_str().unwrap(),
            kind: b["kind"].as_str().unwrap(),
        }
    }

    /// docs/vectors/server-secrets-v2.json, made with Node's crypto: the key
    /// from the server's secret over this label, each case sealed byte for
    /// byte and opened, and nothing opening for another binding or as the
    /// vectors' refusals: the "v1." prefix, no prefix, a changed byte.
    #[test]
    fn the_test_vectors_hold() {
        let v = vectors();
        let secret = data_encoding::BASE64.decode(v["secret"].as_str().unwrap().as_bytes()).unwrap();
        let k = &v["keys"]["eventStreaming"];
        assert_eq!(k["label"].as_str().unwrap().as_bytes(), LABEL);
        let key = derive_key(&secret);
        assert_eq!(data_encoding::HEXLOWER.encode(key.as_ref()), k["key"].as_str().unwrap());
        let e = &v["eventStreaming"];
        let cases = e["cases"].as_array().unwrap();
        for case in cases {
            let binding = binding_of(&case["binding"]);
            assert_eq!(binding.aad(), case["aad"].as_str().unwrap().as_bytes());
            let nonce: [u8; NONCE_LEN] =
                data_encoding::HEXLOWER.decode(case["nonce"].as_str().unwrap().as_bytes()).unwrap().try_into().unwrap();
            let plaintext = case["plaintext"].as_str().unwrap();
            let sealed = seal_with(&key, nonce, &binding, plaintext).unwrap();
            assert_eq!(sealed, case["sealed"].as_str().unwrap());
            assert_eq!(open_with(&key, &binding, &sealed).unwrap().as_str(), plaintext);
        }
        let first = &cases[0];
        let sealed = first["sealed"].as_str().unwrap();
        for wrong in e["wrongBindings"].as_array().unwrap() {
            assert!(open_with(&key, &binding_of(wrong), sealed).is_err());
        }
        let refused = e["refused"].as_array().unwrap();
        assert_eq!(refused.len(), 3);
        for r in refused {
            let opened = open_with(&key, &binding_of(&first["binding"]), r["sealed"].as_str().unwrap());
            assert!(opened.is_err(), "{}", r["why"]);
        }
    }

    /// A destination's secrets sealed before, under the key from the RSA key
    /// ("v1."), aren't read: the prefix alone refuses them, even where the
    /// bytes after it would open, and the destination says to enter them
    /// again.
    #[test]
    fn an_old_v1_value_is_refused_by_its_prefix() {
        let key = [7u8; 32];
        let sealed = seal_with(&key, [1; NONCE_LEN], &A, "{}").unwrap();
        let old = format!("v1.{}", sealed.strip_prefix("v2.").unwrap());
        assert_eq!(open_with(&key, &A, &sealed).unwrap().as_str(), "{}");
        assert_eq!(
            open_with(&key, &A, &old).unwrap_err(),
            "This server can't read the destination's secrets anymore (its keys changed). Enter them again."
        );
    }

    const A: Binding<'static> = Binding {
        id: "dest-a",
        owner: "org-1",
        kind: "webhook",
    };

    #[test]
    fn secrets_round_trip_only_for_their_destination() {
        init(b"keykeeper event streaming tests");
        let sealed = seal(&A, r#"{"url":"https://example.com/hook?sig=abc"}"#).unwrap();
        assert!(sealed.starts_with("v2."));
        assert!(!sealed.contains("example.com"));
        assert_eq!(open(&A, &sealed).unwrap().as_str(), r#"{"url":"https://example.com/hook?sig=abc"}"#);
        // Bound to the destination, its owner, and its kind.
        for other in [
            Binding {
                id: "dest-b",
                ..A
            },
            Binding {
                owner: "org-2",
                ..A
            },
            Binding {
                kind: "sentinel",
                ..A
            },
        ] {
            assert!(open(&other, &sealed).is_err());
        }
        // Tampered or not ours.
        let mut tampered = sealed.into_bytes();
        let last = tampered.len() - 3;
        tampered[last] = if tampered[last] == b'A' {
            b'B'
        } else {
            b'A'
        };
        assert!(open(&A, &String::from_utf8(tampered).unwrap()).is_err());
        assert!(open(&A, "plain text").is_err());
        assert!(open(&A, "v1.AAAA").is_err());
        assert!(open(&A, "v2.AAAA").is_err());
        // A fresh nonce every time.
        assert_ne!(seal(&A, "x").unwrap(), seal(&A, "x").unwrap());
    }
}
