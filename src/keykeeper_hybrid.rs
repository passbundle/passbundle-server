// Keykeeper: the forms of the hybrid wrap and its keys (DESIGN.md in the meta
// repo, "Quantum-safe encryption", "Formats"). The server never wraps or opens
// a key, and never holds one that opens a vault: before it stores a hybrid
// public key, a private form, or a wrap, it checks only that each has the form
// it should, and that a wrap's hash names the recipient's current public key.
// An RSA wrap (types 3 to 6) of an organization key, or of a member's account
// recovery key, is refused. Pinned by
// docs/vectors/hybrid-wrap-v1.json (a copy is in keykeeper_hybrid/vectors):
// its forms, its wraps, and the refusals the server can see without opening;
// for account recovery keys (piece 2), by recovery-at-unlock-v2.json; and for
// legacy contacts' keys by docs/vectors/legacy-contacts-v1.json's server
// checks (DESIGN.md, "Legacy contacts", "On the hybrid wrap").

use data_encoding::BASE64;
use ring::digest;

/// What every wrap starts with.
pub const PREFIX: &str = "pq1.";
const FORMAT: u8 = 1;
/// MLKEM1024-P384.
const KEM_ID: [u8; 2] = [0x00, 0x51];
/// HKDF-SHA384.
const KDF_ID: [u8; 2] = [0x00, 0x02];
/// AES-256-GCM.
const AEAD_ID: [u8; 2] = [0x00, 0x02];
/// A hybrid public key: format 1, the KEM id, the KEM's 1,665 bytes.
const PUBLIC_KEY_LEN: usize = 1668;
/// A wrap's bytes under `pq1.`.
const WRAP_LEN: usize = 1785;
/// A private form (35 bytes) as type 2: AES-256-CBC with PKCS#7 pads it to 48.
const PRIVATE_FORM_CIPHERTEXT_LEN: usize = 48;

/// What a wrap is for, as its header's purpose byte says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// An organization's key, for a member (`users_organizations.akey`).
    OrganizationKey = 1,
    /// A member's user key, for the organization's account recovery
    /// (`users_organizations.reset_password_key`).
    AccountRecovery = 2,
    /// The grantor's user key, for a legacy contact (`emergency_access.key_encrypted`).
    LegacyContact = 3,
    /// The user key, for a device asking to sign in (`auth_requests.enc_key`;
    /// DESIGN.md, "Quantum-safe requests").
    SignInApproval = 4,
    RecoveryHelper = 7,
    #[allow(dead_code, reason = "Used when approving a helper request")]
    RecoveryHandOff = 8,
}

/// Why a hybrid key or wrap isn't taken, in words the person can act on.
pub const NOT_A_PUBLIC_KEY: &str =
    "That isn't a quantum-safe public key this server takes. Update the app, then try again.";
pub const NOT_A_PRIVATE_KEY: &str =
    "That isn't a quantum-safe private key this server takes. Update the app, then try again.";
pub const RSA_WRAP: &str = "This server doesn't take keys shared with RSA. Update the app, then try again.";
pub const NOT_A_WRAP: &str = "That isn't a quantum-safe shared key this server takes. Update the app, then try again.";
pub const OTHER_PURPOSE: &str = "That shared key was made for something else. Update the app, then try again.";
pub const OTHER_RECIPIENT: &str = "That shared key isn't for this person's current key. Reload, then try again.";
/// An account recovery key whose hash doesn't name the organization's current
/// hybrid public key.
pub const OTHER_ORGANIZATION_KEY: &str =
    "That recovery key isn't for this organization's current key. Reload, then try again.";
/// An organization with no hybrid key pair (one made before piece 1), which
/// can't take account recovery keys.
pub const NO_ORGANIZATION_KEY: &str =
    "This organization has no quantum-safe key, so it can't take account recovery keys.";
/// An account made without a hybrid key pair, as upstream's apps and earlier
/// builds of ours make them.
pub const NO_PAIR: &str = "Update the app to make an account on this server.";
/// A new organization's id that isn't a lowercase version 4 UUID.
pub const NOT_AN_ORGANIZATION_ID: &str =
    "That new organization's id isn't one this server takes. Update the app, then try again.";

/// Standard base64 with padding, nothing else (data-encoding's BASE64 refuses
/// spaces, line breaks, and stray bits).
fn decode(text: &str) -> Option<Vec<u8>> {
    BASE64.decode(text.as_bytes()).ok()
}

/// A hybrid public key, as the apps send it: standard base64 of 1,668 bytes,
/// format 1 and MLKEM1024-P384 first. The bytes, when it is one.
pub fn public_key(text: &str) -> Result<Vec<u8>, &'static str> {
    let Some(key) = decode(text) else {
        return Err(NOT_A_PUBLIC_KEY);
    };
    if key.len() != PUBLIC_KEY_LEN || key[0] != FORMAT || key[1..3] != KEM_ID {
        return Err(NOT_A_PUBLIC_KEY);
    }
    Ok(key)
}

/// A hybrid key's private form, as the apps send it: a type 2 string (a
/// 16-byte IV, a 48-byte ciphertext, a 32-byte MAC) under the account's user
/// key or the organization's key, which the server can't open.
pub fn private_form(text: &str) -> Result<(), &'static str> {
    let Some(rest) = text.strip_prefix("2.") else {
        return Err(NOT_A_PRIVATE_KEY);
    };
    let parts: Vec<&str> = rest.split('|').collect();
    let [iv, ct, mac] = parts.as_slice() else {
        return Err(NOT_A_PRIVATE_KEY);
    };
    match (decode(iv), decode(ct), decode(mac)) {
        (Some(iv), Some(ct), Some(mac))
            if iv.len() == 16 && ct.len() == PRIVATE_FORM_CIPHERTEXT_LEN && mac.len() == 32 =>
        {
            Ok(())
        }
        _ => Err(NOT_A_PRIVATE_KEY),
    }
}

/// A hybrid key pair as an app sends it: its public key and its private form,
/// each in its form, both or neither. `None` when neither came.
pub fn pair(public: Option<&str>, private: Option<&str>) -> Result<Option<(String, String)>, &'static str> {
    match (public, private) {
        (None, None) => Ok(None),
        (Some(public), Some(private)) => {
            public_key(public)?;
            private_form(private)?;
            Ok(Some((public.to_owned(), private.to_owned())))
        }
        (None, Some(_)) => Err(NOT_A_PUBLIC_KEY),
        (Some(_), None) => Err(NOT_A_PRIVATE_KEY),
    }
}

/// An RSA wrap, which the server never stores: types 3 to 6 (RSA-OAEP with
/// SHA-256 or SHA-1, and their old forms with a MAC).
pub fn is_rsa_wrap(text: &str) -> bool {
    ["3.", "4.", "5.", "6."].iter().any(|kind| text.starts_with(kind))
}

/// A wrap, checked as the apps check it before they open one, up to where
/// only the recipient can go on: `pq1.` and standard base64, format 1,
/// MLKEM1024-P384 with HKDF-SHA384 and AES-256-GCM, 1,785 bytes, the purpose
/// of the column it's stored in, and the SHA-256 of the recipient's current
/// hybrid public key (as the server keeps it, base64). What the wrap's context
/// names (an organization's id, a member's) is only in HPKE's associated
/// data, which only the recipient can check, when it opens the wrap.
pub fn wrap(text: &str, purpose: Purpose, recipient_public_key: &str) -> Result<(), &'static str> {
    if is_rsa_wrap(text) {
        return Err(RSA_WRAP);
    }
    let Some(body) = text.strip_prefix(PREFIX) else {
        return Err(NOT_A_WRAP);
    };
    let Some(raw) = decode(body) else {
        return Err(NOT_A_WRAP);
    };
    if raw.len() < 7 || raw[0] != FORMAT {
        return Err(NOT_A_WRAP);
    }
    if raw[1..3] != KEM_ID || raw[3..5] != KDF_ID || raw[5..7] != AEAD_ID {
        return Err(NOT_A_WRAP);
    }
    if raw.len() != WRAP_LEN {
        return Err(NOT_A_WRAP);
    }
    if raw[7] != purpose as u8 {
        return Err(OTHER_PURPOSE);
    }
    let Ok(recipient) = public_key(recipient_public_key) else {
        return Err(OTHER_RECIPIENT);
    };
    if raw[8..40] != *digest::digest(&digest::SHA256, &recipient).as_ref() {
        return Err(OTHER_RECIPIENT);
    }
    Ok(())
}

/// A member's account recovery key, as the apps send it wherever one is
/// stored (DESIGN.md in the meta repo, "Account recovery (piece 2)"): a wrap
/// of purpose 2 whose hash names the organization's current hybrid public
/// key, checked as `wrap` checks. An RSA wrap is refused first, and an
/// organization without a hybrid key takes none.
pub fn recovery_key(text: &str, organization_public_key: Option<&str>) -> Result<(), &'static str> {
    if is_rsa_wrap(text) {
        return Err(RSA_WRAP);
    }
    let Some(recipient) = organization_public_key else {
        return Err(NO_ORGANIZATION_KEY);
    };
    match wrap(text, Purpose::AccountRecovery, recipient) {
        Err(OTHER_RECIPIENT) => Err(OTHER_ORGANIZATION_KEY),
        checked => checked,
    }
}

/// A new organization's id, as the browser, the MSP console, or our apps make
/// it, since its owner's wrap of the organization's key names it before the
/// organization exists (DESIGN.md, "Formats"): a random version 4 UUID, in
/// lower case with hyphens, as the server writes ids.
pub fn organization_id(text: &str) -> Result<(), &'static str> {
    let bytes = text.as_bytes();
    let hex = |b: &u8| b.is_ascii_digit() || (b'a'..=b'f').contains(b);
    let form = bytes.len() == 36
        && bytes.iter().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                *b == b'-'
            } else {
                hex(b)
            }
        });
    if !form {
        return Err(NOT_AN_ORGANIZATION_ID);
    }
    // Version 4, and the RFC 9562 variant.
    if bytes[14] != b'4' || !matches!(bytes[19], b'8' | b'9' | b'a' | b'b') {
        return Err(NOT_AN_ORGANIZATION_ID);
    }
    Ok(())
}

/// Stand-ins in the forms the server takes, for tests whose apps' keys and
/// wraps the server never opens: a hybrid public key, a private form, and a
/// wrap naming a given public key. Not keys: the bytes after each header are
/// made up.
#[cfg(test)]
pub mod stand_in {
    use data_encoding::BASE64;
    use ring::digest;

    /// A public key in the form the server takes, from `mark`.
    pub fn public_key(mark: &str) -> String {
        let mut key = vec![1u8, 0x00, 0x51];
        let fill = digest::digest(&digest::SHA256, mark.as_bytes());
        key.extend(fill.as_ref().iter().cycle().take(1665));
        BASE64.encode(&key)
    }

    /// A private form in the form the server takes, from `mark`.
    pub fn private_form(mark: &str) -> String {
        let fill = digest::digest(&digest::SHA256, mark.as_bytes());
        let bytes = |n: usize| BASE64.encode(&fill.as_ref().iter().copied().cycle().take(n).collect::<Vec<u8>>());
        format!("2.{}|{}|{}", bytes(16), bytes(48), bytes(32))
    }

    /// A wrap for `purpose` in the form the server takes, naming the
    /// recipient's public key (base64), the bytes after its header made from
    /// `mark`: two marks make two wraps a test can tell apart.
    pub fn wrap_marked(recipient_public_key: &str, purpose: super::Purpose, mark: &str) -> String {
        marked(recipient_public_key, purpose, Some(mark))
    }

    /// A wrap of an organization's key (purpose 1) in the form the server
    /// takes, naming the recipient's public key (base64).
    pub fn wrap(recipient_public_key: &str) -> String {
        wrap_for(recipient_public_key, super::Purpose::OrganizationKey)
    }

    /// A wrap of a member's user key for an organization's account recovery
    /// (purpose 2) in the form the server takes, naming the organization's
    /// public key (base64).
    pub fn recovery_wrap(organization_public_key: &str) -> String {
        wrap_for(organization_public_key, super::Purpose::AccountRecovery)
    }

    /// A wrap of any purpose in the form the server takes, naming the
    /// recipient's public key (base64).
    pub fn wrap_for(recipient_public_key: &str, purpose: super::Purpose) -> String {
        marked(recipient_public_key, purpose, None)
    }

    /// A member's account recovery key (purpose 2) to the organization's
    /// public key (base64), whose made-up bytes come from `mark`, so a test
    /// can tell which one was kept.
    pub fn recovery_wrap_marked(organization_public_key: &str, mark: &str) -> String {
        marked(organization_public_key, super::Purpose::AccountRecovery, Some(mark))
    }

    fn marked(recipient_public_key: &str, purpose: super::Purpose, mark: Option<&str>) -> String {
        let recipient = BASE64.decode(recipient_public_key.as_bytes()).expect("a public key in base64");
        let mut raw = vec![1u8, 0x00, 0x51, 0x00, 0x02, 0x00, 0x02, purpose as u8];
        raw.extend_from_slice(digest::digest(&digest::SHA256, &recipient).as_ref());
        match mark {
            None => raw.resize(1785, 0x5a),
            Some(mark) => {
                let fill = digest::digest(&digest::SHA256, mark.as_bytes());
                raw.extend(fill.as_ref().iter().cycle().take(1785 - 40));
            }
        }
        format!("pq1.{}", BASE64.encode(&raw))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use super::*;

    fn vectors() -> Value {
        serde_json::from_str(include_str!("keykeeper_hybrid/vectors/hybrid-wrap-v1.json")).unwrap()
    }

    fn public_key_of(v: &Value, name: &str) -> String {
        v["keys"].as_array().unwrap().iter().find(|k| k["name"] == name).unwrap()["publicKey"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    #[test]
    fn the_forms_the_server_takes() {
        let v = vectors();
        for f in v["forms"]["publicKeys"].as_array().unwrap() {
            let valid = public_key(f["value"].as_str().unwrap()).is_ok();
            assert_eq!(valid, f["valid"].as_bool().unwrap(), "public key: {}", f["name"]);
        }
        for f in v["forms"]["privateForms"].as_array().unwrap() {
            let valid = private_form(f["value"].as_str().unwrap()).is_ok();
            assert_eq!(valid, f["valid"].as_bool().unwrap(), "private form: {}", f["name"]);
        }
        for k in v["keys"].as_array().unwrap() {
            let key = public_key(k["publicKey"].as_str().unwrap()).unwrap();
            assert_eq!(
                data_encoding::HEXLOWER.encode(digest::digest(&digest::SHA256, &key).as_ref()),
                k["sha256"].as_str().unwrap()
            );
            if let Some(form) = k["privateFormType2"].as_str() {
                private_form(form).unwrap();
            }
        }
    }

    #[test]
    fn a_pair_comes_whole_or_not_at_all() {
        let v = vectors();
        let ben = v["keys"].as_array().unwrap().iter().find(|k| k["name"] == "ben").unwrap();
        let (public, private) = (ben["publicKey"].as_str().unwrap(), ben["privateFormType2"].as_str().unwrap());
        assert_eq!(pair(None, None), Ok(None));
        assert_eq!(pair(Some(public), Some(private)), Ok(Some((public.to_owned(), private.to_owned()))));
        assert_eq!(pair(Some(public), None), Err(NOT_A_PRIVATE_KEY));
        assert_eq!(pair(None, Some(private)), Err(NOT_A_PUBLIC_KEY));
        assert_eq!(pair(Some(private), Some(private)), Err(NOT_A_PUBLIC_KEY));
        assert_eq!(pair(Some(public), Some(public)), Err(NOT_A_PRIVATE_KEY));
    }

    #[test]
    fn organization_keys_for_their_recipient_are_taken() {
        let v = vectors();
        let mut taken = 0;
        for w in v["wraps"].as_array().unwrap() {
            let recipient = public_key_of(&v, w["recipient"].as_str().unwrap());
            let text = w["wrap"].as_str().unwrap();
            if w["purpose"] == 1 {
                wrap(text, Purpose::OrganizationKey, &recipient).unwrap();
                taken += 1;
            } else {
                assert_eq!(wrap(text, Purpose::OrganizationKey, &recipient), Err(OTHER_PURPOSE), "{}", w["name"]);
            }
        }
        assert!(taken >= 5);
    }

    /// Every refusal the apps make before decapsulating, the server makes
    /// too; what only opening finds, it can't.
    #[test]
    fn the_refusals_the_server_can_see() {
        let v = vectors();
        let mut seen = std::collections::BTreeSet::new();
        for r in v["refusals"].as_array().unwrap() {
            let name = r["name"].as_str().unwrap();
            let text = r["wrap"].as_str().unwrap();
            let recipient = public_key_of(&v, r["reader"].as_str().unwrap());
            // Another column's purpose: as the organization key's, the wrap
            // must say that purpose to be taken there.
            if r["purpose"] != 1 {
                continue;
            }
            let checked = wrap(text, Purpose::OrganizationKey, &recipient);
            let stage = r["refusedAt"].as_str().unwrap();
            seen.insert(stage.to_owned());
            match stage {
                "open" => assert_eq!(checked, Ok(()), "{name}"),
                "purpose" => assert_eq!(checked, Err(OTHER_PURPOSE), "{name}"),
                "recipient" => assert_eq!(checked, Err(OTHER_RECIPIENT), "{name}"),
                "prefix" | "base64" | "format" | "suite" | "length" if is_rsa_wrap(text) => {
                    assert_eq!(checked, Err(RSA_WRAP), "{name}");
                }
                "prefix" | "base64" | "format" | "suite" | "length" => assert_eq!(checked, Err(NOT_A_WRAP), "{name}"),
                other => panic!("{name}: a stage the server doesn't know: {other}"),
            }
        }
        let every: std::collections::BTreeSet<String> =
            ["prefix", "base64", "format", "suite", "length", "purpose", "recipient", "open"]
                .iter()
                .map(|s| (*s).to_owned())
                .collect();
        assert_eq!(seen, every);
    }

    #[test]
    fn rsa_wraps_are_refused() {
        let v = vectors();
        let ben = public_key_of(&v, "ben");
        for kind in ["3.", "4.", "5.", "6."] {
            let text = format!("{kind}AAAA");
            assert!(is_rsa_wrap(&text));
            assert_eq!(wrap(&text, Purpose::OrganizationKey, &ben), Err(RSA_WRAP));
        }
        assert!(!is_rsa_wrap("2.AAAA|AAAA|AAAA"));
        assert!(!is_rsa_wrap(PREFIX));
    }

    /// A wrap's bytes without `pq1.`, or under another prefix, aren't one.
    #[test]
    fn a_wrap_needs_its_prefix() {
        let v = vectors();
        let w = &v["wraps"][0];
        let text = w["wrap"].as_str().unwrap();
        let recipient = public_key_of(&v, w["recipient"].as_str().unwrap());
        assert_eq!(wrap(text, Purpose::OrganizationKey, &recipient), Ok(()));
        let body = text.strip_prefix(PREFIX).unwrap();
        for other in [body.to_owned(), format!("pq2.{body}"), format!("2.{body}"), format!(" pq1.{body}")] {
            assert_eq!(wrap(&other, Purpose::OrganizationKey, &recipient), Err(NOT_A_WRAP));
        }
    }

    #[test]
    fn a_recipient_with_no_hybrid_key_takes_no_wrap() {
        let v = vectors();
        let text = v["wraps"][0]["wrap"].as_str().unwrap();
        assert_eq!(wrap(text, Purpose::OrganizationKey, ""), Err(OTHER_RECIPIENT));
    }

    #[test]
    fn new_organization_ids() {
        for good in ["0a3d6f9c-2e5b-4a8d-b1c4-7f0a3d6e9b27", "1b4e7a0d-3f6c-4b9e-a2d5-8c1f4a7e0d39"] {
            assert_eq!(organization_id(good), Ok(()), "{good}");
        }
        for bad in [
            "0A3D6F9C-2E5B-4A8D-B1C4-7F0A3D6E9B27",
            "0a3d6f9c-2e5b-4a8d-B1c4-7f0a3d6e9b27",
            "0a3d6f9c-2e5b-1a8d-b1c4-7f0a3d6e9b27",
            "0a3d6f9c-2e5b-4a8d-c1c4-7f0a3d6e9b27",
            "0a3d6f9c2e5b4a8db1c47f0a3d6e9b27",
            "{0a3d6f9c-2e5b-4a8d-b1c4-7f0a3d6e9b27}",
            "0a3d6f9c-2e5b-4a8d-b1c4-7f0a3d6e9b2",
            "0a3d6f9c-2e5b-4a8d-b1c4-7f0a3d6e9b27 ",
            "0a3d6f9c_2e5b-4a8d-b1c4-7f0a3d6e9b27",
            "0a3d6f9c-2e5b-4a8d-b1c4-7f0a3d6e9g27",
            "",
        ] {
            assert_eq!(organization_id(bad), Err(NOT_AN_ORGANIZATION_ID), "{bad:?}");
        }
    }

    fn legacy_contacts() -> Value {
        serde_json::from_str(include_str!("keykeeper_hybrid/vectors/legacy-contacts-v1.json")).unwrap()
    }

    /// What the server takes as a legacy contact's key, for Cleo as the
    /// contact: each of the vectors' server checks, with the sentence it
    /// refuses with (DESIGN.md, "Legacy contacts", "On the hybrid wrap").
    #[test]
    fn legacy_contacts_keys_as_the_vectors_say() {
        let v = legacy_contacts();
        assert_eq!(v["purpose"]["purpose"], Purpose::LegacyContact as u8);
        let cleo = v["contact"]["publicKey"].as_str().unwrap();
        public_key(cleo).unwrap();
        let checks = v["serverChecks"].as_array().unwrap();
        let mut refusals = std::collections::BTreeSet::new();
        for c in checks {
            let name = c["name"].as_str().unwrap();
            let checked = wrap(c["wrap"].as_str().unwrap(), Purpose::LegacyContact, cleo);
            let want = match c["refusal"].as_str() {
                None => Ok(()),
                Some("rsa") => Err(RSA_WRAP),
                Some("form") => Err(NOT_A_WRAP),
                Some("purpose") => Err(OTHER_PURPOSE),
                Some("recipient") => Err(OTHER_RECIPIENT),
                Some(other) => panic!("{name}: a refusal the server doesn't know: {other}"),
            };
            assert_eq!(checked, want, "{name}");
            assert_eq!(c["taken"].as_bool().unwrap(), want.is_ok(), "{name}");
            refusals.insert(c["refusal"].as_str().unwrap_or("taken").to_owned());
        }
        assert_eq!(refusals.into_iter().collect::<Vec<_>>(), ["form", "purpose", "recipient", "rsa", "taken"]);
        // Both of the vectors' wraps are Cleo's, and neither is anyone else's
        // or an organization key.
        for w in v["wraps"].as_array().unwrap() {
            let text = w["wrap"].as_str().unwrap();
            assert_eq!(wrap(text, Purpose::LegacyContact, cleo), Ok(()));
            assert_eq!(wrap(text, Purpose::OrganizationKey, cleo), Err(OTHER_PURPOSE));
            assert_eq!(wrap(text, Purpose::LegacyContact, &public_key_of(&vectors(), "dev")), Err(OTHER_RECIPIENT));
            assert_eq!(wrap(text, Purpose::LegacyContact, ""), Err(OTHER_RECIPIENT));
        }
        // The same contact key as hybrid-wrap-v1.json's Cleo.
        assert_eq!(cleo, public_key_of(&vectors(), "cleo"));
    }

    #[test]
    fn the_stand_ins_have_the_forms_the_server_takes() {
        let key = stand_in::public_key("ana");
        assert_ne!(key, stand_in::public_key("ben"));
        public_key(&key).unwrap();
        private_form(&stand_in::private_form("ana")).unwrap();
        assert_eq!(wrap(&stand_in::wrap(&key), Purpose::OrganizationKey, &key), Ok(()));
        assert_eq!(
            wrap(&stand_in::wrap(&key), Purpose::OrganizationKey, &stand_in::public_key("ben")),
            Err(OTHER_RECIPIENT)
        );
        assert_eq!(recovery_key(&stand_in::recovery_wrap(&key), Some(&key)), Ok(()));
        let marked = stand_in::recovery_wrap_marked(&key, "a");
        assert_eq!(recovery_key(&marked, Some(&key)), Ok(()));
        assert_ne!(marked, stand_in::recovery_wrap_marked(&key, "b"));
        assert_eq!(recovery_key(&stand_in::wrap(&key), Some(&key)), Err(OTHER_PURPOSE));
        let marked = stand_in::wrap_marked(&key, Purpose::LegacyContact, "one");
        assert_eq!(wrap(&marked, Purpose::LegacyContact, &key), Ok(()));
        assert_eq!(wrap(&marked, Purpose::OrganizationKey, &key), Err(OTHER_PURPOSE));
        assert_ne!(marked, stand_in::wrap_marked(&key, Purpose::LegacyContact, "two"));
        assert_eq!(stand_in::wrap_marked(&key, Purpose::OrganizationKey, "one").len(), stand_in::wrap(&key).len());
    }

    fn recovery_vectors() -> Value {
        serde_json::from_str(include_str!("keykeeper_hybrid/vectors/recovery-at-unlock-v2.json")).unwrap()
    }

    /// docs/vectors/recovery-at-unlock-v2.json's `serverForms`: what the
    /// server takes as a member's account recovery key in the organization,
    /// and where it refuses the rest (DESIGN.md, "Account recovery (piece 2)").
    #[test]
    fn account_recovery_keys_the_server_takes() {
        let v = recovery_vectors();
        let organization = v["organization"]["publicKey"].as_str().unwrap();
        // The same organization key as hybrid-wrap-v1.json's Acme.
        assert_eq!(organization, public_key_of(&vectors(), "acme"));
        for f in v["serverForms"].as_array().unwrap() {
            let expected = match f["refused"].as_str() {
                None => Ok(()),
                Some("rsa") => Err(RSA_WRAP),
                Some("form") => Err(NOT_A_WRAP),
                Some("purpose") => Err(OTHER_PURPOSE),
                Some("recipient") => Err(OTHER_ORGANIZATION_KEY),
                Some(other) => panic!("a refusal the server doesn't name: {other}"),
            };
            assert_eq!(recovery_key(f["value"].as_str().unwrap(), Some(organization)), expected, "{}", f["name"]);
        }
        // The member's key isn't taken for another organization's key, nor by
        // an organization without one.
        let wrap = v["enrollment"]["resetPasswordKey"].as_str().unwrap();
        assert_eq!(recovery_key(wrap, Some(v["other"]["publicKey"].as_str().unwrap())), Err(OTHER_ORGANIZATION_KEY));
        assert_eq!(recovery_key(wrap, None), Err(NO_ORGANIZATION_KEY));
        // RSA first, with or without a key.
        assert_eq!(recovery_key(v["old"]["resetPasswordKey"].as_str().unwrap(), None), Err(RSA_WRAP));
        assert_eq!(recovery_key("", Some(organization)), Err(NOT_A_WRAP));
    }
}
