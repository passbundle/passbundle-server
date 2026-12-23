// Keykeeper: the user key's signing key (DESIGN.md, "The user key's signing
// key", in the meta repo). A device that holds the user key derives an ECDSA
// P-384 key from it and the account's id; the server keeps only the public
// key. To set a new master password without the old one, a device signs a
// challenge the server made and a hash of the new values, so nothing it sends
// can be replayed or moved to other values, and a session without the user
// key can't replace it. src/keykeeper_recovery/vectors/recovery-code-v1.json
// pins the messages, the forms, and what mustn't verify.

use chrono::Utc;
use data_encoding::BASE64;
use openssl::{
    bn::BigNumContext,
    ec::{EcGroup, EcPoint},
    nid::Nid,
};
use ring::{digest, signature};
use rocket::{Route, serde::json::Json};

use super::notices;
use crate::{
    api::{ApiResult, JsonResult, core::keykeeper_new_device::describe_device},
    auth::Headers,
    db::{
        DbConn,
        models::{
            SignedIn, UserId,
            keykeeper_recovery::{AccountRecovery, ChallengePurpose, RecoveryChallenge, thirty_two_bytes},
            keykeeper_recovery_steps::NotMade,
        },
    },
    mail::RecoveryNotice,
};

pub fn routes() -> Vec<Route> {
    routes![challenge, register]
}

const PROOF_LABEL: &[u8] = b"passbundle user key proof v1";
const VALUES_LABEL: &[u8] = b"passbundle new master password v1";
/// An uncompressed P-384 point: 0x04, then x and y.
const PUBLIC_KEY_LEN: usize = 97;
/// r then s, 48 bytes each.
const SIGNATURE_LEN: usize = 96;

/// What a signature is for, the part of its message that keeps one purpose's
/// from standing in for another's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    Register,
    Finish,
    /// A new master password from a device that still unlocks
    /// (keykeeper_unlocked_reset.rs).
    WithoutCurrent,
}

impl Purpose {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Register => "register",
            Self::Finish => "finish",
            Self::WithoutCurrent => "without-current",
        }
    }
}

/// A signing public key as the server takes it: 97 bytes in standard base64,
/// uncompressed, and a point on the curve.
pub fn public_key_form(text: &str) -> Option<[u8; PUBLIC_KEY_LEN]> {
    let bytes: [u8; PUBLIC_KEY_LEN] = BASE64.decode(text.as_bytes()).ok()?.try_into().ok()?;
    if bytes[0] != 4 {
        return None;
    }
    let group = EcGroup::from_curve_name(Nid::SECP384R1).ok()?;
    let mut context = BigNumContext::new().ok()?;
    let point = EcPoint::from_bytes(&group, &bytes, &mut context).ok()?;
    let on_curve = point.is_on_curve(&group, &mut context).ok()? && !point.is_infinity(&group);
    on_curve.then_some(bytes)
}

fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut context = digest::Context::new(&digest::SHA256);
    for part in parts {
        context.update(part);
    }
    let mut hash = [0; 32];
    hash.copy_from_slice(context.finish().as_ref());
    hash
}

/// The new values a finished recovery signs, each as the device sent it.
pub struct NewValues<'a> {
    pub request_id: &'a str,
    pub master_password_hash: &'a str,
    /// The user key under the new master key.
    pub key: &'a str,
    /// `type:iterations:memory:parallelism`, the last two empty for PBKDF2.
    pub kdf: &'a str,
    pub code_proof_hash: &'a str,
    pub code_wrap: &'a str,
}

impl NewValues<'_> {
    /// The values' hash: the label, then each value, each followed by a zero
    /// byte. Only a helper's finish sends the last four values.
    pub fn hash(&self) -> [u8; 32] {
        self.with_halves([""; 4])
    }

    pub fn with_halves(&self, halves: [&str; 4]) -> [u8; 32] {
        let values =
            [self.request_id, self.master_password_hash, self.key, self.kdf, self.code_proof_hash, self.code_wrap];
        let mut parts: Vec<&[u8]> = vec![VALUES_LABEL, &[0]];
        for value in values.into_iter().chain(halves) {
            parts.push(value.as_bytes());
            parts.push(&[0]);
        }
        sha256(&parts)
    }
}

/// What a `register` signature covers besides its challenge: the SHA-256 of
/// the public key.
fn key_hash(key: &[u8; PUBLIC_KEY_LEN]) -> [u8; 32] {
    sha256(&[key])
}

/// Whether `signature` (standard base64) is by `key` over `challenge`
/// (standard base64) and `hash`, for this purpose and account.
pub fn verify(
    key: &[u8; PUBLIC_KEY_LEN],
    purpose: Purpose,
    user: &UserId,
    challenge: &str,
    hash: &[u8; 32],
    signature: &str,
) -> bool {
    let (Some(challenge), Ok(signature)) = (thirty_two_bytes(challenge), BASE64.decode(signature.as_bytes())) else {
        return false;
    };
    if signature.len() != SIGNATURE_LEN {
        return false;
    }
    let user = user.to_string();
    let mut message = Vec::with_capacity(PROOF_LABEL.len() + user.len() + 96);
    for part in [PROOF_LABEL, purpose.as_str().as_bytes(), user.as_bytes()] {
        message.extend_from_slice(part);
        message.push(0);
    }
    message.extend_from_slice(&challenge);
    message.extend_from_slice(hash);
    signature::UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, key).verify(&message, &signature).is_ok()
}

const NOT_A_KEY: &str = "That isn't a key this server can confirm recoveries with. Update the app, then try again.";
const NOT_SIGNED: &str = "This device couldn't show that it holds your account's key, so nothing was saved. Lock PassBundle, unlock it, and try again.";
const CHALLENGE_GONE: &str = "That took too long, so nothing was saved. Try again.";

/// A public key with its `register` signature, checked for this account: the
/// key as it's kept. The challenge is the caller's to take, in the
/// transaction that saves the key.
pub fn registered_key(user: &UserId, key: &str, challenge: &str, signature: &str) -> ApiResult<String> {
    let Some(bytes) = public_key_form(key) else {
        err!(NOT_A_KEY)
    };
    if !verify(&bytes, Purpose::Register, user, challenge, &key_hash(&bytes), signature) {
        err!(NOT_SIGNED)
    }
    Ok(BASE64.encode(&bytes))
}

/// A challenge for this device to sign when it registers the signing key:
/// used once, good for 5 minutes.
#[post("/keykeeper/user-key-signing-key/challenge")]
async fn challenge(headers: Headers, conn: DbConn) -> JsonResult {
    let now = Utc::now().naive_utc();
    let challenge = RecoveryChallenge::new(&headers.user.uuid, &headers.device.uuid, ChallengePurpose::Register, now);
    challenge.replace(&conn).await?;
    Ok(Json(json!({
        "challenge": challenge.challenge,
        "expiresAt": crate::util::format_date(&challenge.expires_at),
        "object": "keykeeperChallenge",
    })))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegisterData {
    master_password_hash: String,
    public_key: String,
    challenge: String,
    signature: String,
}

/// Registers the signing key, or replaces it (H3): with the master password's
/// hash, and a signature by the key itself over the challenge, so a session
/// alone can't. Replacing another key is told by email and to every device
/// (L-b). Everything is checked before the challenge is taken.
#[put("/keykeeper/user-key-signing-key", data = "<data>")]
async fn register(data: Json<RegisterData>, headers: Headers, conn: DbConn) -> JsonResult {
    let user = &headers.user;
    if !user.check_valid_password(&data.master_password_hash) {
        err!("Invalid password")
    }
    let key = registered_key(&user.uuid, &data.public_key, &data.challenge, &data.signature)?;
    let signed_in = SignedIn::of(user);
    let saved = AccountRecovery::register_signing_key(
        &signed_in,
        &headers.device.uuid,
        key,
        data.challenge.clone(),
        Utc::now().naive_utc(),
        &conn,
    );
    let replaced = match saved.await? {
        Ok(replaced) => replaced,
        Err(NotMade::Challenge | NotMade::Strict) => err!(CHALLENGE_GONE),
    };
    if replaced {
        let notice = RecoveryNotice::SigningKeyReplaced {
            device: &describe_device(headers.device.atype, &headers.device.name),
        };
        notices::tell(user, &notice, &conn).await;
    }
    Ok(Json(json!({ "registered": true, "replaced": replaced })))
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    const VECTORS: &str = include_str!("../../../keykeeper_recovery/vectors/recovery-code-v1.json");

    fn vectors() -> Value {
        serde_json::from_str(VECTORS).expect("recovery-code-v1.json")
    }

    fn text<'a>(value: &'a Value, name: &str) -> &'a str {
        value[name].as_str().unwrap_or_else(|| panic!("{name} in {value}"))
    }

    fn hex32(value: &Value) -> [u8; 32] {
        data_encoding::HEXLOWER.decode(value.as_str().unwrap().as_bytes()).unwrap().try_into().unwrap()
    }

    fn key_of(v: &Value, name: &str) -> [u8; PUBLIC_KEY_LEN] {
        let keys = v["signingKeys"].as_array().unwrap();
        public_key_form(text(keys.iter().find(|k| text(k, "name") == name).unwrap(), "publicKey")).expect(name)
    }

    /// The public keys the server takes and refuses: a byte short,
    /// compressed, off the curve, the point at infinity, all zeros, and
    /// base64url.
    #[test]
    fn signing_keys_against_the_vectors() {
        let v = vectors();
        let forms = v["publicKeyForms"]["signingKeys"].as_array().unwrap();
        assert!(forms.len() >= 7);
        let wrong: Vec<&str> = forms
            .iter()
            .filter(|form| public_key_form(text(form, "value")).is_some() != form["valid"].as_bool().unwrap())
            .map(|form| text(form, "name"))
            .collect();
        assert!(wrong.is_empty(), "keys taken or refused against the vectors: {wrong:?}");
        for key in v["signingKeys"].as_array().unwrap() {
            assert!(public_key_form(text(key, "publicKey")).is_some(), "{}", text(key, "name"));
        }
    }

    /// Each signature for a purpose the first part has verifies over its
    /// challenge and hash, the hash is the one worked out here from the
    /// values, and the ones that mustn't verify don't.
    #[test]
    fn signatures_against_the_vectors() {
        let v = vectors();
        let mut checked = 0;
        for case in v["challenges"].as_array().unwrap() {
            let purpose = match text(case, "purpose") {
                "register" => Purpose::Register,
                "finish" => Purpose::Finish,
                _ => continue,
            };
            let name = text(case, "name");
            let user = UserId::from(text(case, "userId").to_owned());
            let key = key_of(&v, text(case, "signingKey"));
            let hash = hex32(&case["hash"]);
            if purpose == Purpose::Register {
                assert_eq!(hash, key_hash(&key), "{name}");
            } else {
                let values = &case["values"];
                let worked_out = NewValues {
                    request_id: text(values, "requestId"),
                    master_password_hash: text(values, "masterPasswordHash"),
                    key: text(values, "key"),
                    kdf: text(values, "kdf"),
                    code_proof_hash: text(values, "recoveryCodeProofHash"),
                    code_wrap: text(values, "recoveryCodeWrap"),
                };
                let halves =
                    ["helperHalfWrap", "serverHalf", "approvalKey", "keyWrap"].map(|field| text(values, field));
                assert_eq!(hash, worked_out.with_halves(halves), "{name}");
                checked += 1;
            }
            let (challenge, signature) = (text(case, "challenge"), text(case, "signature"));
            assert!(verify(&key, purpose, &user, challenge, &hash, signature), "{name}");
            // Not for another purpose, account, or challenge, nor cut short.
            let other = if purpose == Purpose::Register {
                Purpose::Finish
            } else {
                Purpose::Register
            };
            assert!(!verify(&key, other, &user, challenge, &hash, signature), "{name}");
            assert!(!verify(&key, purpose, &UserId::from("another".to_owned()), challenge, &hash, signature), "{name}");
            assert!(!verify(&key, purpose, &user, &BASE64.encode(&[7; 32]), &hash, signature), "{name}");
            assert!(!verify(&key, purpose, &user, challenge, &hash, &signature[4..]), "{name}");
        }
        assert!(checked > 0, "a finish with a new recovery code");

        for case in v["signatureRefusals"].as_array().unwrap() {
            let purpose = match text(case, "purpose") {
                "register" => Purpose::Register,
                "finish" => Purpose::Finish,
                _ => continue,
            };
            let user = UserId::from(text(case, "userId").to_owned());
            let key = key_of(&v, text(case, "signingKey"));
            assert!(
                !verify(&key, purpose, &user, text(case, "challenge"), &hex32(&case["hash"]), text(case, "signature")),
                "{}",
                text(case, "name")
            );
        }
    }

    /// Registering checks the key's form and its own signature, with a
    /// sentence for each, before anything is saved.
    #[test]
    fn a_key_comes_with_its_own_signature() {
        let v = vectors();
        let case = v["challenges"].as_array().unwrap().iter().find(|c| text(c, "purpose") == "register").unwrap();
        let user = UserId::from(text(case, "userId").to_owned());
        let key = BASE64.encode(&key_of(&v, text(case, "signingKey")));
        let (challenge, signature) = (text(case, "challenge"), text(case, "signature"));
        assert_eq!(registered_key(&user, &key, challenge, signature).unwrap(), key);
        let other = v["signingKeys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| text(k, "publicKey"))
            .find(|k| *k != key)
            .expect("another account's key");
        let refused = |key: &str, signature: &str| {
            registered_key(&user, key, challenge, signature).expect_err("refused").message().to_owned()
        };
        assert_eq!(refused(other, signature), NOT_SIGNED);
        assert_eq!(refused("AAAA", signature), NOT_A_KEY);
        assert_eq!(refused(&key, ""), NOT_SIGNED);
    }
}
