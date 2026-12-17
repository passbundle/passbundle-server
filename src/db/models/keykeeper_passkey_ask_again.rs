// Keykeeper: asking again before a passkey sign-in (DESIGN.md, "Passkeys",
// "Asking again before a passkey sign-in (D38)", in the meta repo). A
// person's setting and an organization's, each off (an unlocked vault counts
// as verified, the default), on every site, or on chosen sites. The apps ask
// where either says so for a passkey's relying party ID: the stricter wins.
//
// A person's chosen sites are encrypted with their account's key, so the
// server keeps a ciphertext it can't read and checks only its form; an
// organization's are domains the server checks (`site`), as the clients and
// the core do, by the same rules. Matching a passkey's relying party ID to
// them is the apps' (the clients' and the core's), never the server's.

use diesel::prelude::*;
use serde_json::Value;

use crate::{
    api::{ApiResult, EmptyResult},
    db::{
        DbConn,
        keykeeper_schema::{org_passkey_ask_again, user_passkey_ask_again},
    },
    error::MapResult,
};

use super::{OrganizationId, UserId, valid_enc_string};

/// The most sites one setting names.
pub const MAX_SITES: usize = 100;

/// The longest a site may be, as a host name is.
const MAX_SITE: usize = 253;

/// The longest a person's encrypted sites may be: a hundred of the longest
/// sites, encrypted and in base64, with room.
pub const MAX_ENCRYPTED_SITES: usize = 48 * 1024;

/// When PassBundle asks again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AskAgainMode {
    /// Never: an unlocked vault counts as verified, as before.
    Off,
    /// Before every passkey sign-in.
    EverySite,
    /// Before a passkey sign-in on the sites chosen.
    ChosenSites,
}

impl AskAgainMode {
    /// Its name in the API, in the sync, and in the database.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::EverySite => "everySite",
            Self::ChosenSites => "chosenSites",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "off" => Some(Self::Off),
            "everySite" => Some(Self::EverySite),
            "chosenSites" => Some(Self::ChosenSites),
            _ => None,
        }
    }

    pub fn is_on(self) -> bool {
        self != Self::Off
    }
}

/// A site as a setting keeps it, or None if it isn't one (DESIGN.md, "How
/// chosen sites are matched"): lowercased and trimmed, with anything up to
/// `://`, and from the first `/`, `?`, `#`, or `:` after it, taken off, and
/// one dot at the end; then a host name of letters, digits, and hyphens
/// between dots, each part 1 to 63 characters that doesn't start or end with
/// a hyphen, at most 253 in all, whose last part isn't all digits (an IP
/// address is no relying party ID). An internationalized name is kept in its
/// `xn--` form, as WebAuthn's relying party IDs are.
pub fn site(text: &str) -> Option<String> {
    let text = text.trim().to_ascii_lowercase();
    let rest = match text.find("://") {
        Some(at) => &text[at + 3..],
        None => text.as_str(),
    };
    let end = rest.find(['/', '?', '#', ':']).unwrap_or(rest.len());
    let host = &rest[..end];
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > MAX_SITE {
        return None;
    }
    let parts: Vec<&str> = host.split('.').collect();
    let good = |part: &&str| {
        !part.is_empty()
            && part.len() <= 63
            && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !part.starts_with('-')
            && !part.ends_with('-')
    };
    if !parts.iter().all(good) || parts.last().is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit())) {
        return None;
    }
    Some(host.to_owned())
}

/// An organization's chosen sites, as typed: each checked, the same one kept
/// once, in their order. Blank lines don't count. Refused with the first line
/// that isn't a site (1 is the first), and when there are none or more than
/// MAX_SITES.
pub fn chosen_sites(lines: &[String]) -> Result<Vec<String>, String> {
    let mut sites: Vec<String> = Vec::new();
    for (at, line) in lines.iter().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let Some(site) = site(line) else {
            return Err(format!("Line {} isn't a site, such as example.com.", at + 1));
        };
        if !sites.contains(&site) {
            sites.push(site);
        }
    }
    if sites.is_empty() {
        return Err("Add at least one site, such as example.com.".to_owned());
    }
    if sites.len() > MAX_SITES {
        return Err(format!("Choose at most {MAX_SITES} sites."));
    }
    Ok(sites)
}

/// An organization's setting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AskAgain {
    pub mode: AskAgainMode,
    /// The sites, checked; empty unless the mode is ChosenSites.
    pub sites: Vec<String>,
}

impl AskAgain {
    pub fn off() -> Self {
        Self {
            mode: AskAgainMode::Off,
            sites: Vec::new(),
        }
    }

    /// From a mode and the lines typed for it: a mode this server doesn't
    /// know is refused, and so are chosen sites that aren't (chosen_sites).
    /// The other modes keep no sites.
    pub fn from_request(mode: &str, lines: &[String]) -> Result<Self, String> {
        let Some(mode) = AskAgainMode::parse(mode) else {
            return Err("Choose off, everySite, or chosenSites.".to_owned());
        };
        let sites = match mode {
            AskAgainMode::ChosenSites => chosen_sites(lines)?,
            AskAgainMode::Off | AskAgainMode::EverySite => Vec::new(),
        };
        Ok(Self {
            mode,
            sites,
        })
    }

    /// As the sync and the API send it: `{"mode", "sites"}`.
    pub fn to_json(&self) -> Value {
        json!({ "mode": self.mode.as_str(), "sites": self.sites })
    }

    /// Read from its row. A mode or sites this server doesn't know, or that
    /// aren't right anymore, are taken as off: a setting that can't be read
    /// never asks on sites nobody chose. Chosen sites read without one are
    /// off too.
    fn from_row(mode: &str, sites: &str) -> Self {
        let Some(mode) = AskAgainMode::parse(mode) else {
            return Self::off();
        };
        if mode != AskAgainMode::ChosenSites {
            return Self {
                mode,
                sites: Vec::new(),
            };
        }
        let lines: Vec<String> = serde_json::from_str(sites).unwrap_or_default();
        match chosen_sites(&lines) {
            Ok(sites) => Self {
                mode,
                sites,
            },
            Err(_) => Self::off(),
        }
    }
}

/// A person's setting: their chosen sites are encrypted with their account's
/// key, so only its form is checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnAskAgain {
    pub mode: AskAgainMode,
    /// `2.<iv>|<data>|<mac>`, only with ChosenSites.
    pub encrypted_sites: Option<String>,
}

impl OwnAskAgain {
    pub fn off() -> Self {
        Self {
            mode: AskAgainMode::Off,
            encrypted_sites: None,
        }
    }

    /// From a mode and its encrypted sites: chosen sites need them, in the
    /// form an encrypted value has and no longer than MAX_ENCRYPTED_SITES;
    /// the other modes keep none.
    pub fn from_request(mode: &str, encrypted_sites: Option<&str>) -> Result<Self, String> {
        let Some(mode) = AskAgainMode::parse(mode) else {
            return Err("Choose off, everySite, or chosenSites.".to_owned());
        };
        let encrypted_sites = match mode {
            AskAgainMode::ChosenSites => {
                let Some(sites) = encrypted_sites.filter(|s| s.len() <= MAX_ENCRYPTED_SITES && valid_enc_string(s))
                else {
                    return Err("Choose at least one site, encrypted with your account's key.".to_owned());
                };
                Some(sites.to_owned())
            }
            AskAgainMode::Off | AskAgainMode::EverySite => None,
        };
        Ok(Self {
            mode,
            encrypted_sites,
        })
    }

    /// As the sync and the API send it: `{"mode", "encryptedSites"}`.
    pub fn to_json(&self) -> Value {
        json!({ "mode": self.mode.as_str(), "encryptedSites": self.encrypted_sites })
    }

    fn from_row(mode: &str, sites: &str) -> Self {
        match AskAgainMode::parse(mode) {
            Some(AskAgainMode::ChosenSites) if valid_enc_string(sites) => Self {
                mode: AskAgainMode::ChosenSites,
                encrypted_sites: Some(sites.to_owned()),
            },
            Some(mode @ (AskAgainMode::Off | AskAgainMode::EverySite)) => Self {
                mode,
                encrypted_sites: None,
            },
            _ => Self::off(),
        }
    }
}

#[derive(Identifiable, Queryable, Insertable, AsChangeset)]
#[diesel(table_name = user_passkey_ask_again)]
#[diesel(primary_key(user_uuid))]
pub struct UserPasskeyAskAgain {
    pub user_uuid: UserId,
    pub mode: String,
    pub sites: String,
}

impl UserPasskeyAskAgain {
    /// Someone's own setting. Without a row, off.
    pub async fn get(user_uuid: &UserId, conn: &DbConn) -> ApiResult<OwnAskAgain> {
        let user_uuid = user_uuid.clone();
        conn.run(move |conn| {
            user_passkey_ask_again::table
                .filter(user_passkey_ask_again::user_uuid.eq(user_uuid))
                .select((user_passkey_ask_again::mode, user_passkey_ask_again::sites))
                .first::<(String, String)>(conn)
                .optional()
                .map(|row| row.map_or_else(OwnAskAgain::off, |(mode, sites)| OwnAskAgain::from_row(&mode, &sites)))
                .map_res("Error reading someone's passkey setting")
        })
        .await
    }

    /// Saves it. Off keeps no row.
    pub async fn set(user_uuid: &UserId, setting: &OwnAskAgain, conn: &DbConn) -> EmptyResult {
        let row = Self {
            user_uuid: user_uuid.clone(),
            mode: setting.mode.as_str().to_owned(),
            sites: setting.encrypted_sites.clone().unwrap_or_default(),
        };
        let off = !setting.mode.is_on();
        conn.run(move |conn| {
            diesel::delete(user_passkey_ask_again::table.filter(user_passkey_ask_again::user_uuid.eq(&row.user_uuid)))
                .execute(conn)
                .map_res("Error saving someone's passkey setting")
                .map(|_: usize| ())?;
            if off {
                return Ok(());
            }
            diesel::insert_into(user_passkey_ask_again::table)
                .values(&row)
                .execute(conn)
                .map_res("Error saving someone's passkey setting")
        })
        .await
    }
}

#[derive(Identifiable, Queryable, Insertable, AsChangeset)]
#[diesel(table_name = org_passkey_ask_again)]
#[diesel(primary_key(org_uuid))]
pub struct OrgPasskeyAskAgain {
    pub org_uuid: OrganizationId,
    pub mode: String,
    pub sites: String,
}

impl OrgPasskeyAskAgain {
    /// The organization's setting. Without a row, off.
    pub async fn get(org_uuid: &OrganizationId, conn: &DbConn) -> ApiResult<AskAgain> {
        let org_uuid = org_uuid.clone();
        conn.run(move |conn| {
            org_passkey_ask_again::table
                .filter(org_passkey_ask_again::org_uuid.eq(org_uuid))
                .select((org_passkey_ask_again::mode, org_passkey_ask_again::sites))
                .first::<(String, String)>(conn)
                .optional()
                .map(|row| row.map_or_else(AskAgain::off, |(mode, sites)| AskAgain::from_row(&mode, &sites)))
                .map_res("Error reading an organization's passkey setting")
        })
        .await
    }

    /// Saves it. Off keeps no row.
    pub async fn set(org_uuid: &OrganizationId, setting: &AskAgain, conn: &DbConn) -> EmptyResult {
        let row = Self {
            org_uuid: org_uuid.clone(),
            mode: setting.mode.as_str().to_owned(),
            sites: serde_json::to_string(&setting.sites).unwrap_or_else(|_| "[]".to_owned()),
        };
        let off = !setting.mode.is_on();
        conn.run(move |conn| {
            diesel::delete(org_passkey_ask_again::table.filter(org_passkey_ask_again::org_uuid.eq(&row.org_uuid)))
                .execute(conn)
                .map_res("Error saving an organization's passkey setting")
                .map(|_: usize| ())?;
            if off {
                return Ok(());
            }
            diesel::insert_into(org_passkey_ask_again::table)
                .values(&row)
                .execute(conn)
                .map_res("Error saving an organization's passkey setting")
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The cases every copy of the site rules is tested on: the server's, the
    /// clients' (passkey-ask-again.spec.ts), and the core's
    /// (passkey_ask_again.rs).
    const KEPT: [(&str, &str); 11] = [
        ("example.com", "example.com"),
        ("  Example.COM  ", "example.com"),
        ("https://www.example.com/login?next=1", "www.example.com"),
        ("example.com:8443", "example.com"),
        ("example.com.", "example.com"),
        ("http://example.com#top", "example.com"),
        ("localhost", "localhost"),
        ("xn--bcher-kva.example", "xn--bcher-kva.example"),
        ("login.example.co.uk", "login.example.co.uk"),
        ("a-b.example", "a-b.example"),
        ("4chan.org", "4chan.org"),
    ];

    const REFUSED: [&str; 14] = [
        "",
        "   ",
        "https://",
        "exa mple.com",
        "example..com",
        ".example.com",
        "-example.com",
        "example-.com",
        "bücher.example",
        "user@example.com",
        "*.example.com",
        "example.com..",
        "192.168.1.1",
        "example_site.com",
    ];

    #[test]
    fn each_site_is_kept_or_refused_by_the_same_rules_everywhere() {
        for (typed, kept) in KEPT {
            assert_eq!(site(typed).as_deref(), Some(kept), "{typed:?}");
        }
        for typed in REFUSED {
            assert_eq!(site(typed), None, "{typed:?}");
        }
        // Each part at most 63 characters, and the whole at most 253.
        let part = "a".repeat(63);
        assert!(site(&format!("{part}.com")).is_some());
        assert!(site(&format!("{}.com", "a".repeat(64))).is_none());
        let long = [part.as_str(), part.as_str(), part.as_str(), &"b".repeat(61)].join(".");
        assert_eq!(long.len(), 253);
        assert!(site(&long).is_some());
        assert!(site(&format!("c{long}")).is_none());
    }

    #[test]
    fn chosen_sites_are_checked_line_by_line_kept_once_and_counted() {
        let lines = |l: &[&str]| l.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            chosen_sites(&lines(&["Example.com", "https://example.com/x", "bank.test"])),
            Ok(vec!["example.com".to_owned(), "bank.test".to_owned()])
        );
        assert_eq!(
            chosen_sites(&lines(&["example.com", "not a site"])),
            Err("Line 2 isn't a site, such as example.com.".to_owned())
        );
        // Blank lines don't count, but count as lines.
        assert_eq!(chosen_sites(&lines(&["", "bank.test", " "])), Ok(vec!["bank.test".to_owned()]));
        assert_eq!(
            chosen_sites(&lines(&["", "bank.test", "x y"])),
            Err("Line 3 isn't a site, such as example.com.".to_owned())
        );
        assert_eq!(chosen_sites(&[]), Err("Add at least one site, such as example.com.".to_owned()));
        assert_eq!(chosen_sites(&lines(&["  "])), Err("Add at least one site, such as example.com.".to_owned()));
        let many: Vec<String> = (0..=MAX_SITES).map(|n| format!("site{n}.test")).collect();
        assert_eq!(chosen_sites(&many), Err("Choose at most 100 sites.".to_owned()));
        assert_eq!(chosen_sites(&many[..MAX_SITES]).map(|s| s.len()), Ok(MAX_SITES));
    }

    #[test]
    fn its_modes_have_one_name_each_and_what_cant_be_read_is_off() {
        for mode in [AskAgainMode::Off, AskAgainMode::EverySite, AskAgainMode::ChosenSites] {
            assert_eq!(AskAgainMode::parse(mode.as_str()), Some(mode));
        }
        assert_eq!(AskAgainMode::parse("EverySite"), None);
        assert!(AskAgain::from_request("always", &[]).is_err());
        assert_eq!(AskAgain::from_request("everySite", &["ignored".to_owned()]).unwrap().sites, Vec::<String>::new());
        assert_eq!(AskAgain::from_row("everySite", "[]"), AskAgain::from_request("everySite", &[]).unwrap());
        assert_eq!(AskAgain::from_row("sometimes", "[]"), AskAgain::off());
        assert_eq!(AskAgain::from_row("chosenSites", "[]"), AskAgain::off());
        assert_eq!(AskAgain::from_row("chosenSites", "not json"), AskAgain::off());
        assert_eq!(AskAgain::from_row("chosenSites", r#"["bank.test"]"#).sites, vec!["bank.test".to_owned()]);
        assert_eq!(
            AskAgain::from_request("chosenSites", &["bank.test".to_owned()]).unwrap().to_json(),
            json!({ "mode": "chosenSites", "sites": ["bank.test"] })
        );
    }

    #[test]
    fn a_persons_sites_are_kept_only_as_an_encrypted_value() {
        let sealed = "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAA|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        assert!(valid_enc_string(sealed));
        let own = OwnAskAgain::from_request("chosenSites", Some(sealed)).unwrap();
        assert_eq!(own.to_json(), json!({ "mode": "chosenSites", "encryptedSites": sealed }));
        assert!(OwnAskAgain::from_request("chosenSites", None).is_err());
        assert!(OwnAskAgain::from_request("chosenSites", Some("bank.test")).is_err());
        let huge = format!("2.{}|AAAA|AAAA", "A".repeat(MAX_ENCRYPTED_SITES));
        assert!(OwnAskAgain::from_request("chosenSites", Some(&huge)).is_err());
        assert_eq!(OwnAskAgain::from_request("everySite", Some(sealed)).unwrap().encrypted_sites, None);
        assert_eq!(OwnAskAgain::from_row("chosenSites", "not sealed"), OwnAskAgain::off());
        assert_eq!(OwnAskAgain::from_row("off", ""), OwnAskAgain::off());
        assert_eq!(OwnAskAgain::off().to_json(), json!({ "mode": "off", "encryptedSites": null }));
    }
}
