// Keykeeper: the server's secret (DESIGN.md, "The server's secret"). 32
// bytes from the OS's random source, made on the first start and kept in a
// file of their own (SERVER_SECRET_FILENAME: `server_secret.key` beside
// rsa_key.pem by default), written the way rsa_key.pem and vapid_key.pem are
// and never to the database: one line of standard base64 with padding. Every
// key the server derives comes from it, each with HKDF-SHA256 (RFC 5869:
// extracted with an empty salt, expanded with a label of its own as info, 32
// bytes): the key its tokens are signed with (HS256), and the keys that seal
// event destinations' secrets, single sign-on client secrets, and install
// command tokens, and that hash site fix reporters. None comes from the RSA
// key any more, whose public half nothing publishes now. A file that's there
// but isn't exactly that stops the server, naming the file; it's never
// replaced. Test vectors: docs/vectors/server-secrets-v2.json in the meta repo
// (a copy is in src/vectors here), made with Node's crypto alone.

use ring::{
    hkdf,
    rand::{SecureRandom, SystemRandom},
};
use zeroize::Zeroizing;

/// The secret's length, in bytes.
pub const LENGTH: usize = 32;

/// The label the tokens' key is derived over. Each feature that keeps a
/// secret has a label of its own beside its code.
pub const JWT_LABEL: &[u8] = b"passbundle jwt v0";

/// HKDF-SHA256 of the secret (RFC 5869): extracted with an empty salt (as
/// HashLen zero bytes), then expanded with the label as info, to 32 bytes.
pub fn derive(secret: &[u8], label: &[u8]) -> Zeroizing<[u8; 32]> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &[]).extract(secret);
    let info = [label];
    let okm = prk.expand(&info, hkdf::HKDF_SHA256).expect("32 bytes is within HKDF-SHA256's limit");
    let mut key = Zeroizing::new([0u8; 32]);
    okm.fill(&mut *key).expect("HKDF-SHA256 gives 32 bytes");
    key
}

/// What the file holds for a secret: its standard base64, with padding, and
/// a newline.
pub fn file_text(secret: &[u8; LENGTH]) -> Zeroizing<String> {
    Zeroizing::new(format!("{}\n", data_encoding::BASE64.encode(secret)))
}

/// The secret a file holds, or why it isn't one: exactly one line of standard
/// base64 with padding for 32 bytes, with or without a line ending after it
/// (`\n`, or `\r\n`, which an editor may add). Nothing else is taken: no
/// spaces, no other line, no other alphabet, no other length.
pub fn parse(bytes: &[u8]) -> Result<Zeroizing<[u8; LENGTH]>, &'static str> {
    let line = bytes.strip_suffix(b"\n").map_or(bytes, |b| b.strip_suffix(b"\r").unwrap_or(b));
    if line.is_empty() {
        return Err("it's empty");
    }
    if line.iter().any(|&b| !(b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))) {
        return Err("it isn't one line of standard base64");
    }
    let decoded =
        Zeroizing::new(data_encoding::BASE64.decode(line).map_err(|_| "it isn't standard base64 with padding")?);
    let secret: [u8; LENGTH] = decoded.get(..LENGTH).and_then(|b| b.try_into().ok()).ok_or("it isn't 32 bytes")?;
    Ok(Zeroizing::new(secret))
}

/// The server's secret from its file, made once if there's none: read
/// through `operator` (the storage the file's folder is on) as `file_name`.
/// `shown_as` names the file in what the server logs or stops with.
pub async fn load_or_create(
    operator: &opendal::Operator,
    file_name: &str,
    shown_as: &str,
) -> Result<Zeroizing<[u8; LENGTH]>, crate::Error> {
    match operator.read(file_name).await {
        Ok(buffer) => {
            let bytes = Zeroizing::new(buffer.to_vec());
            match parse(&bytes) {
                Ok(secret) => Ok(secret),
                Err(why) => err!(format!(
                    "The server's secret file '{shown_as}' can't be used: {why}. It must hold one line, the standard \
                     base64 of 32 bytes. Put back the file this server was using, or remove it to make a new one \
                     (which signs everyone out and needs event destinations' secrets, single sign-on client \
                     secrets, and install commands made again: DESIGN.md, \"The server's secret\")."
                )),
            }
        }
        Err(e) if e.kind() == opendal::ErrorKind::NotFound => {
            let mut secret = Zeroizing::new([0u8; LENGTH]);
            SystemRandom::new()
                .fill(&mut *secret)
                .map_err(|_| std::io::Error::other("No randomness for the server's secret"))?;
            operator.write(file_name, file_text(&secret).as_bytes().to_vec()).await?;
            info!("Server secret '{shown_as}' created");
            Ok(secret)
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vectors() -> serde_json::Value {
        serde_json::from_str(include_str!("vectors/server-secrets-v2.json")).unwrap()
    }

    fn secret_of(v: &serde_json::Value) -> [u8; LENGTH] {
        data_encoding::BASE64.decode(v["secret"].as_str().unwrap().as_bytes()).unwrap().try_into().unwrap()
    }

    /// docs/vectors/server-secrets-v2.json, made with Node's crypto: each key
    /// is HKDF-SHA256 of the secret over its label, and the tokens' label is
    /// this one.
    #[test]
    fn every_key_derives_as_the_vectors_say() {
        let v = vectors();
        let secret = secret_of(&v);
        let keys = v["keys"].as_object().unwrap();
        assert_eq!(keys.len(), 5);
        for (name, k) in keys {
            let label = k["label"].as_str().unwrap();
            assert_eq!(
                data_encoding::HEXLOWER.encode(&*derive(&secret, label.as_bytes())),
                k["key"].as_str().unwrap(),
                "{name}"
            );
        }
        assert_eq!(v["keys"]["jwt"]["label"].as_str().unwrap().as_bytes(), JWT_LABEL);
    }

    /// The file's form: the vectors' secret is written as their file, which
    /// reads back, as do its variants; every file they refuse is refused.
    #[test]
    fn the_file_holds_one_line_of_base64_for_32_bytes() {
        let v = vectors();
        let secret = secret_of(&v);
        assert_eq!(file_text(&secret).as_str(), v["file"].as_str().unwrap());
        assert_eq!(*parse(v["file"].as_str().unwrap().as_bytes()).unwrap(), secret);
        for variant in v["fileVariants"].as_array().unwrap() {
            assert_eq!(*parse(variant["text"].as_str().unwrap().as_bytes()).unwrap(), secret, "{}", variant["why"]);
        }
        let refused = v["refusedFiles"].as_array().unwrap();
        assert!(refused.len() >= 9);
        // Every file taken that must be refused, named at once.
        let taken: Vec<&str> = refused
            .iter()
            .filter(|file| parse(file["text"].as_str().unwrap().as_bytes()).is_ok())
            .map(|file| file["why"].as_str().unwrap())
            .collect();
        assert!(taken.is_empty(), "files taken that must be refused: {taken:?}");
        // Not text at all.
        assert!(parse(&[0xff; 45]).is_err());
    }

    fn folder() -> (std::path::PathBuf, opendal::Operator) {
        let dir = std::env::temp_dir().join(format!("keykeeper-server-secret-{}", crate::util::get_uuid()));
        std::fs::create_dir_all(&dir).unwrap();
        let operator = crate::storage::operator_for_path(dir.to_str().unwrap()).unwrap();
        (dir, operator)
    }

    /// Made once, on the first start, as one line in its file; every start
    /// after reads the same secret, and nothing writes the file again.
    #[rocket::async_test]
    async fn the_secret_is_made_once_and_kept_across_restarts() {
        let (dir, operator) = folder();
        let file = dir.join("server_secret.key");
        let made = load_or_create(&operator, "server_secret.key", "server_secret.key").await.unwrap();
        let text = std::fs::read_to_string(&file).unwrap();
        assert_eq!(text, *file_text(&made));
        assert_eq!(text.lines().count(), 1);
        let written = std::fs::metadata(&file).unwrap().modified().unwrap();
        for _ in 0..3 {
            let again = load_or_create(&operator, "server_secret.key", "server_secret.key").await.unwrap();
            assert_eq!(*again, *made);
        }
        assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
        assert_eq!(std::fs::metadata(&file).unwrap().modified().unwrap(), written);
        // Another folder, another secret.
        let (other_dir, other) = folder();
        assert_ne!(*load_or_create(&other, "server_secret.key", "other").await.unwrap(), *made);
        std::fs::remove_dir_all(dir).unwrap();
        std::fs::remove_dir_all(other_dir).unwrap();
    }

    /// Written as the RSA key and the VAPID key are, through the same storage,
    /// so its permissions are theirs.
    #[cfg(unix)]
    #[rocket::async_test]
    async fn the_file_has_the_rsa_keys_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, operator) = folder();
        operator.write("rsa_key.pem", b"stand-in for the RSA key".to_vec()).await.unwrap();
        load_or_create(&operator, "server_secret.key", "server_secret.key").await.unwrap();
        let mode = |name: &str| std::fs::metadata(dir.join(name)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode("server_secret.key"), mode("rsa_key.pem"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// A file that's there but isn't a secret stops the server with a message
    /// naming it, and stays exactly as it was: no new secret is made over it.
    #[rocket::async_test]
    async fn a_malformed_file_stops_the_server_and_is_never_replaced() {
        let v = vectors();
        // Every file that didn't stop the server, or changed, named at once.
        let mut wrong = Vec::new();
        for file in v["refusedFiles"].as_array().unwrap() {
            let why = file["why"].as_str().unwrap();
            let (dir, operator) = folder();
            let text = file["text"].as_str().unwrap();
            std::fs::write(dir.join("server_secret.key"), text).unwrap();
            let refused = load_or_create(&operator, "server_secret.key", "/srv/data/server_secret.key").await;
            let message = refused.err().map(|e| e.message().to_owned()).unwrap_or_default();
            if !message.contains("'/srv/data/server_secret.key'") {
                wrong.push(format!("{why}: started ({message:?})"));
            }
            if std::fs::read_to_string(dir.join("server_secret.key")).unwrap() != text {
                wrong.push(format!("{why}: the file changed"));
            }
            std::fs::remove_dir_all(dir).unwrap();
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}
