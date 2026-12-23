// Keykeeper: a family's invite link (DESIGN.md, "A family's invite link", in
// the meta repo). The link is the web vault's address with the organization's
// id, a token, and a join secret. The owner's or admin's browser makes the
// token and the secret; the server keeps only the token's SHA-256, compares
// it in constant time, and never sees the secret. The link's settings (the
// token and the secret among them) are kept encrypted with the family's key
// by that browser, so owners and admins can show the link again and the
// server can't read it.
//
// Also each join with a link (its proof, whether approval was automatic
// then, the shared folder it gave, whether it's done, and each owner's email
// about it), and who said "No thanks" to the suggestion to add a legacy
// contact.

use chrono::{NaiveDateTime, TimeDelta};
use data_encoding::BASE64URL_NOPAD;
use diesel::prelude::*;

use crate::{
    api::{ApiResult, EmptyResult},
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{family_link_join_notices, family_link_joins, family_links, legacy_contact_suggestions},
        schema::{collections, users, users_organizations},
        write_locked,
    },
    error::MapResult,
};

use super::{
    BeforeSending, CollectionId, MembershipId, MembershipStatus, MembershipType, OrganizationId, UserId,
    keykeeper_folder_permissions::{Grid, write_user_grant},
    keykeeper_stale_saves::lock_row,
};

/// How long a link works, in days, as the owner picks it.
pub const FAMILY_LINK_DAYS: [i64; 3] = [1, 7, 30];

/// The most of a link's sealed settings the server keeps.
const MAX_SEALED: usize = 2048;

/// A link's token: 32 random bytes in base64url without padding.
pub fn valid_family_link_token(token: &str) -> bool {
    token.len() == 43 && BASE64URL_NOPAD.decode(token.as_bytes()).is_ok_and(|bytes| bytes.len() == 32)
}

/// A link's sealed settings: encrypted with the family's key as upstream
/// encrypts with symmetric keys, `2.<iv>|<data>|<mac>`. The server checks
/// only the form; it can't read them.
pub fn valid_sealed_settings(sealed: &str) -> bool {
    sealed.len() <= MAX_SEALED && super::valid_enc_string(sealed)
}

/// What the server keeps of a token: the base64 SHA-256 of it.
fn family_token_hash(token: &str) -> String {
    super::token_hash(token)
}

#[derive(Identifiable, Queryable, Insertable, AsChangeset, Clone, Debug)]
#[diesel(table_name = family_links)]
#[diesel(primary_key(org_uuid))]
#[diesel(treat_none_as_null = true)]
pub struct FamilyLink {
    pub org_uuid: OrganizationId,
    /// The SHA-256 of the link's token, never the token. None while the link
    /// is off.
    pub token_hash: Option<String>,
    /// The link's settings, encrypted with the family's key by the browser
    /// that saved them. When the link is off, settings that say so.
    pub sealed: String,
    /// Whether people who join with it are let in without an owner's or
    /// admin's tap. Off by default.
    pub automatic: bool,
    /// When the link stops working. None while it's off.
    pub expires_at: Option<NaiveDateTime>,
    /// Who made it: the join page says they invited the person, and the link
    /// works only while they're one of the family's owners or admins.
    pub made_by: Option<UserId>,
    pub made_at: NaiveDateTime,
    /// The shared folder people who join with it get, Can edit.
    pub collection_uuid: Option<CollectionId>,
}

impl FamilyLink {
    /// A new link for a family, made by `by` at `now`: its token's hash, never
    /// the token, and the settings the browser sealed.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        org_uuid: OrganizationId,
        token: &str,
        sealed: String,
        automatic: bool,
        days: i64,
        by: UserId,
        collection: Option<CollectionId>,
        now: NaiveDateTime,
    ) -> Self {
        Self {
            org_uuid,
            token_hash: Some(family_token_hash(token)),
            sealed,
            automatic,
            expires_at: Some(now + TimeDelta::days(days)),
            made_by: Some(by),
            made_at: now,
            collection_uuid: collection,
        }
    }

    /// Whether `token` is this link's: its hash compared with the one kept, in
    /// constant time. Never for a link that's off.
    pub fn matches(&self, token: &str) -> bool {
        match &self.token_hash {
            Some(hash) => crate::crypto::ct_eq(family_token_hash(token), hash),
            None => no_link_matches(token),
        }
    }

    /// Whether the link works at `now`: on, and not ended.
    pub fn is_live(&self, now: NaiveDateTime) -> bool {
        self.token_hash.is_some() && self.expires_at.is_some_and(|ends| now < ends)
    }

    /// Turns the link off: no token works, and the settings the browser
    /// sealed say it's off.
    pub fn turn_off(&mut self, sealed: String) {
        self.token_hash = None;
        self.expires_at = None;
        self.automatic = false;
        self.sealed = sealed;
    }

    pub async fn find(org_uuid: &OrganizationId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| family_links::table.filter(family_links::org_uuid.eq(org_uuid)).first::<Self>(conn).ok())
            .await
    }

    /// The live link of this family that `token` is, at `now`, or None,
    /// whatever the reason: no link, a wrong or replaced token, a link that
    /// ended or is off. The token is compared in constant time, with the same
    /// work when there's no link, so neither the answer nor its timing tells
    /// the reasons apart.
    pub async fn live_for_token(
        org_uuid: &OrganizationId,
        token: &str,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> Option<Self> {
        let Some(link) = Self::find(org_uuid, conn).await else {
            no_link_matches(token);
            return None;
        };
        (link.matches(token) && link.is_live(now)).then_some(link)
    }

    /// Saves it: a new link, a replaced one, or a change.
    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(family_links::table.filter(family_links::org_uuid.eq(&self.org_uuid)))
                .execute(conn)
                .map(|_| ())
                .map_res("Error saving the invite link")?;
            diesel::insert_into(family_links::table)
                .values(self)
                .execute(conn)
                .map(|_| ())
                .map_res("Error saving the invite link")
        })
        .await
    }

    /// After someone leaves the family or is removed or revoked: its link,
    /// if it lets people in automatically, waits for a tap from now on,
    /// until an owner or admin turns automatic on again or makes a new link
    /// (DESIGN.md, "A family's invite link"). So a link they kept, used with
    /// any address, only asks. In the caller's transaction (a removal's).
    pub fn one_tap_in(org_uuid: &OrganizationId, conn: &mut DbConnInner) -> QueryResult<()> {
        diesel::update(
            family_links::table.filter(family_links::org_uuid.eq(org_uuid)).filter(family_links::automatic.eq(true)),
        )
        .set(family_links::automatic.eq(false))
        .execute(conn)
        .map(drop)
    }

    /// `one_tap_in`, by itself (a revoke, saved first).
    pub async fn one_tap(org_uuid: &OrganizationId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| Self::one_tap_in(org_uuid, conn).map_res("Error changing the invite link")).await
    }
}

/// The same work as comparing a token's hash, for no link, so timing doesn't
/// tell the two apart. Always false.
fn no_link_matches(token: &str) -> bool {
    // The base64 of 32 zero bytes: the length of a real hash, and no token's
    // (SHA-256 has no known preimage for it).
    const NO_TOKEN: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let _ = std::hint::black_box(crate::crypto::ct_eq(family_token_hash(token), NO_TOKEN));
    false
}

/// How long a try of a join that took an owner's email about it has to send
/// it before another try takes it again: one that stopped between taking it
/// and sending it (the server stopped) leaves it taken, and nothing sent.
const NOTICE_CLAIM_FOR: TimeDelta = TimeDelta::minutes(10);

/// Someone who joined a family with its link.
#[derive(Identifiable, Queryable, Insertable, Clone, Debug)]
#[diesel(table_name = family_link_joins)]
#[diesel(primary_key(membership_uuid))]
pub struct FamilyLinkJoin {
    pub membership_uuid: MembershipId,
    pub org_uuid: OrganizationId,
    /// That the joining browser knew the link's join secret, bound to the
    /// person's public key (the install command's join proof), for the apps
    /// that let people in on their own.
    pub proof: Option<String>,
    /// Whether the link let people in automatically when they joined.
    pub automatic: bool,
    pub joined_at: NaiveDateTime,
    /// The shared folder the join gave Can edit in, with its place: the
    /// link's when they joined. None when it named none.
    pub collection_uuid: Option<CollectionId>,
    /// When the join was done: accepted, and each of the family's owners
    /// told. Trying again after that changes nothing, even once the family
    /// has a new link or other folders. None until then: a join that stopped
    /// before is picked up when its person tries again.
    pub completed_at: Option<NaiveDateTime>,
}

impl FamilyLinkJoin {
    /// `insert`, in a transaction the caller holds: the membership's own, so
    /// the place, the record of how it was taken, and Can edit for `user` in
    /// the shared folder it names (as the install command gives Everyone,
    /// keykeeper_folder_permissions.rs) are written together, and the folder
    /// is never given again. Only while the folder is still the family's.
    pub fn insert_in(&self, user: &UserId, conn: &mut DbConnInner) -> QueryResult<()> {
        let mut record = self.clone();
        if let Some(folder) = &self.collection_uuid {
            let the_familys = collections::table
                .filter(collections::uuid.eq(folder))
                .filter(collections::org_uuid.eq(&self.org_uuid))
                .count()
                .get_result::<i64>(conn)?
                > 0;
            if the_familys {
                write_user_grant(conn, user, folder, &Grid::preset(false, false, false))?;
            } else {
                record.collection_uuid = None;
            }
        }
        diesel::insert_into(family_link_joins::table).values(&record).execute(conn).map(drop)
    }

    /// The join is done, at `at`, once each of the family's confirmed owners
    /// (not the person who joined) has been told about it, or at once where
    /// the server sends no email (`mail`): trying again then changes nothing.
    /// Decided under the join's lock with the owners as they are then, never
    /// a list a try read before: a try that stalled doesn't finish a join an
    /// owner made since hasn't heard about, and an owner demoted meanwhile
    /// isn't waited for.
    pub async fn complete_once_told(
        membership_uuid: &MembershipId,
        mail: bool,
        at: NaiveDateTime,
        conn: &DbConn,
    ) -> EmptyResult {
        conn.run(move |conn| {
            write_locked(
                conn,
                |_| Ok(()),
                |conn| {
                    let Some(org) = lock_row!(
                        conn,
                        family_link_joins,
                        family_link_joins::membership_uuid,
                        membership_uuid,
                        family_link_joins::org_uuid,
                        OrganizationId
                    )?
                    else {
                        return Ok(());
                    };
                    if mail && !every_owner_told(conn, membership_uuid, &org)? {
                        return Ok(());
                    }
                    diesel::update(
                        family_link_joins::table
                            .filter(family_link_joins::membership_uuid.eq(membership_uuid))
                            .filter(family_link_joins::completed_at.is_null()),
                    )
                    .set(family_link_joins::completed_at.eq(Some(at)))
                    .execute(conn)
                    .map(drop)
                },
            )
        })
        .await
        .map_res("Error noting that a join with a family's link is done")
    }

    /// Takes the email to `owner` about this join for this try to send, at
    /// `now`: the first time, or when a try that took it never said it went
    /// and has had NOTICE_CLAIM_FOR. Never once it went, and never while
    /// another try is sending it. Tries of one join take its emails one at a
    /// time, holding its record's row. The answer is this try's hold on it,
    /// marked with `now`, which says whether it's still this try's when it
    /// comes to send it (`NoticeClaim::check`).
    pub async fn claim_notice(
        membership_uuid: &MembershipId,
        owner: &UserId,
        now: NaiveDateTime,
        conn: &DbConn,
    ) -> ApiResult<Option<NoticeClaim>> {
        conn.run(move |conn| {
            write_locked(
                conn,
                |_| Ok(()),
                |conn| {
                    let join = lock_row!(
                        conn,
                        family_link_joins,
                        family_link_joins::membership_uuid,
                        membership_uuid,
                        family_link_joins::membership_uuid,
                        MembershipId
                    )?;
                    if join.is_none() {
                        return Ok(None);
                    }
                    let notice = family_link_join_notices::table
                        .filter(family_link_join_notices::membership_uuid.eq(membership_uuid))
                        .filter(family_link_join_notices::owner_uuid.eq(owner));
                    let taken = notice
                        .select((family_link_join_notices::claimed_at, family_link_join_notices::sent_at))
                        .first::<(NaiveDateTime, Option<NaiveDateTime>)>(conn)
                        .optional()?;
                    let ours = match taken {
                        None => {
                            diesel::insert_into(family_link_join_notices::table)
                                .values((
                                    family_link_join_notices::membership_uuid.eq(membership_uuid),
                                    family_link_join_notices::owner_uuid.eq(owner),
                                    family_link_join_notices::claimed_at.eq(now),
                                ))
                                .execute(conn)?;
                            true
                        }
                        // Taken by a try that stopped before it was sent, or
                        // stalled: taken over, with this try's moment.
                        Some((claimed, None)) if claimed <= now - NOTICE_CLAIM_FOR => {
                            diesel::update(notice.filter(family_link_join_notices::sent_at.is_null()))
                                .set(family_link_join_notices::claimed_at.eq(now))
                                .execute(conn)?;
                            true
                        }
                        // Sent, or being sent by another try.
                        Some(_) => false,
                    };
                    Ok(ours.then(|| NoticeClaim {
                        membership_uuid: membership_uuid.clone(),
                        owner: owner.clone(),
                        taken_at: now,
                    }))
                },
            )
        })
        .await
        .map_res("Error taking an owner's email about a join")
    }

    pub async fn find(membership_uuid: &MembershipId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            family_link_joins::table
                .filter(family_link_joins::membership_uuid.eq(membership_uuid))
                .first::<Self>(conn)
                .ok()
        })
        .await
    }

    /// The proof of a join made at sign-up, which had no account id to bind
    /// one to: the first one the joining browser sends, never replaced.
    pub async fn add_proof(membership_uuid: &MembershipId, proof: String, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::update(
                family_link_joins::table
                    .filter(family_link_joins::membership_uuid.eq(membership_uuid))
                    .filter(family_link_joins::proof.is_null()),
            )
            .set(family_link_joins::proof.eq(proof))
            .execute(conn)
            .map(|_| ())
            .map_res("Error recording a join's proof")
        })
        .await
    }

    /// A family's joins with its link, newest first.
    pub async fn for_org(org_uuid: &OrganizationId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            family_link_joins::table
                .filter(family_link_joins::org_uuid.eq(org_uuid))
                .order(family_link_joins::joined_at.desc())
                .load::<Self>(conn)
                .unwrap_or_default()
        })
        .await
    }
}

/// Whether each of the family's confirmed owners, other than the person who
/// joined, has been told about the join (`family_link_join_notices`).
fn every_owner_told(conn: &mut DbConnInner, membership_uuid: &MembershipId, org: &OrganizationId) -> QueryResult<bool> {
    let joiner = users_organizations::table
        .filter(users_organizations::uuid.eq(membership_uuid))
        .select(users_organizations::user_uuid)
        .first::<UserId>(conn)
        .optional()?;
    let owners = users_organizations::table
        .filter(users_organizations::org_uuid.eq(org))
        .filter(users_organizations::atype.eq(MembershipType::Owner as i32))
        .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
        .select(users_organizations::user_uuid)
        .load::<UserId>(conn)?;
    let told = family_link_join_notices::table
        .filter(family_link_join_notices::membership_uuid.eq(membership_uuid))
        .filter(family_link_join_notices::sent_at.is_not_null())
        .select(family_link_join_notices::owner_uuid)
        .load::<UserId>(conn)?;
    Ok(owners.iter().filter(|owner| Some(*owner) != joiner.as_ref()).all(|owner| told.contains(owner)))
}

/// One try's hold on the email to one of a family's owners about a join with
/// its link (`FamilyLinkJoin::claim_notice`): whose join, which owner, and
/// when this try took it. That moment says whether the email is still this
/// try's: a try that stalled past NOTICE_CLAIM_FOR may have been taken over
/// by another, whose moment is later, and then what this one does to the
/// email (noting it sent, or letting it go) changes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NoticeClaim {
    pub membership_uuid: MembershipId,
    pub owner: UserId,
    pub taken_at: NaiveDateTime,
}

impl NoticeClaim {
    /// The same each time this email goes to this owner: the join and the
    /// owner, hashed so the message says nothing of them. It's the email's
    /// Message-ID, so a mail app shows one that went twice (a try that sent
    /// it and stopped before noting it, or one taken over while it was
    /// sending) as the one message.
    pub fn delivery_id(&self) -> String {
        let key = format!("{}|{}", self.membership_uuid, self.owner);
        format!("family-link-join.{}", crate::crypto::sha256_hex(key.as_bytes()))
    }

    /// Looks again at the email just before it goes, as a plan's reminder is
    /// (`ReminderSend::check`): whether this try still holds it (not sent,
    /// and not taken over since), and whether its owner is still one of the
    /// family's confirmed owners, with their address now. An owner demoted
    /// or removed, an address changed, or a try that stalled while another
    /// took it over, between taking it and sending it, sends nothing to the
    /// old.
    pub async fn check(&self, conn: &DbConn) -> ApiResult<BeforeSending> {
        let claim = self.clone();
        conn.run(move |conn| {
            conn.transaction(|conn| claim.check_in(conn))
                .map_res("Error looking again at an owner's email about a join")
        })
        .await
    }

    fn check_in(&self, conn: &mut DbConnInner) -> QueryResult<BeforeSending> {
        let ours = family_link_join_notices::table
            .filter(family_link_join_notices::membership_uuid.eq(&self.membership_uuid))
            .filter(family_link_join_notices::owner_uuid.eq(&self.owner))
            .filter(family_link_join_notices::sent_at.is_null())
            .filter(family_link_join_notices::claimed_at.eq(self.taken_at))
            .count()
            .get_result::<i64>(conn)?
            > 0;
        if !ours {
            return Ok(BeforeSending::NotOurs);
        }
        let Some(org) = family_link_joins::table
            .filter(family_link_joins::membership_uuid.eq(&self.membership_uuid))
            .select(family_link_joins::org_uuid)
            .first::<OrganizationId>(conn)
            .optional()?
        else {
            return Ok(BeforeSending::NotOurs);
        };
        let still_an_owner = users_organizations::table
            .filter(users_organizations::org_uuid.eq(&org))
            .filter(users_organizations::user_uuid.eq(&self.owner))
            .filter(users_organizations::atype.eq(MembershipType::Owner as i32))
            .filter(users_organizations::status.eq(MembershipStatus::Confirmed as i32))
            .count()
            .get_result::<i64>(conn)?
            > 0;
        if !still_an_owner {
            return Ok(BeforeSending::LetGo);
        }
        let address =
            users::table.filter(users::uuid.eq(&self.owner)).select(users::email).first::<String>(conn).optional()?;
        Ok(address.map_or(BeforeSending::LetGo, BeforeSending::Send))
    }

    /// The email went, at `at`: it never goes to this owner again. Only while
    /// this try still holds it: one another try took over is that try's to
    /// send and note, with the same Message-ID.
    pub async fn sent(&self, at: NaiveDateTime, conn: &DbConn) -> EmptyResult {
        let claim = self.clone();
        conn.run(move |conn| {
            diesel::update(
                family_link_join_notices::table
                    .filter(family_link_join_notices::membership_uuid.eq(&claim.membership_uuid))
                    .filter(family_link_join_notices::owner_uuid.eq(&claim.owner))
                    .filter(family_link_join_notices::sent_at.is_null())
                    .filter(family_link_join_notices::claimed_at.eq(claim.taken_at)),
            )
            .set(family_link_join_notices::sent_at.eq(Some(at)))
            .execute(conn)
            .map(drop)
            .map_res("Error noting an owner's email about a join as sent")
        })
        .await
    }

    /// The email didn't go, or isn't this owner's any more: the person's next
    /// try takes it again, while they're still an owner. Only while this try
    /// still holds it: one another try took over is that try's.
    pub async fn release(&self, conn: &DbConn) -> EmptyResult {
        let claim = self.clone();
        conn.run(move |conn| {
            diesel::delete(
                family_link_join_notices::table
                    .filter(family_link_join_notices::membership_uuid.eq(&claim.membership_uuid))
                    .filter(family_link_join_notices::owner_uuid.eq(&claim.owner))
                    .filter(family_link_join_notices::sent_at.is_null())
                    .filter(family_link_join_notices::claimed_at.eq(claim.taken_at)),
            )
            .execute(conn)
            .map(drop)
            .map_res("Error letting an owner's email about a join go")
        })
        .await
    }
}

/// "No thanks" to the suggestion to add a legacy contact.
pub struct LegacyContactSuggestion;

impl LegacyContactSuggestion {
    pub async fn dismissed(user_uuid: &UserId, conn: &DbConn) -> bool {
        conn.run(move |conn| {
            legacy_contact_suggestions::table
                .filter(legacy_contact_suggestions::user_uuid.eq(user_uuid))
                .count()
                .get_result::<i64>(conn)
                .is_ok_and(|n| n > 0)
        })
        .await
    }

    pub async fn dismiss(user_uuid: &UserId, now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(
                legacy_contact_suggestions::table.filter(legacy_contact_suggestions::user_uuid.eq(user_uuid)),
            )
            .execute(conn)
            .map(|_| ())
            .map_res("Error saving the answer to the suggestion")?;
            diesel::insert_into(legacy_contact_suggestions::table)
                .values((
                    legacy_contact_suggestions::user_uuid.eq(user_uuid),
                    legacy_contact_suggestions::dismissed_at.eq(now),
                ))
                .execute(conn)
                .map(|_| ())
                .map_res("Error saving the answer to the suggestion")
        })
        .await
    }
}

#[cfg(all(test, sqlite))]
mod tests {
    use super::*;
    use crate::db::{
        DbPool,
        models::{Organization, User},
    };

    const TOKEN: &str = "dGhpcnR5LXR3byBieXRlcyBvZiBhIHRlc3QgdG9rZW4";
    const OTHER: &str = "YW5vdGhlciB0aGlydHktdHdvLWJ5dGUgdG9rZW4uLi4";
    const SEALED: &str = "2.AAAAAAAAAAAAAAAAAAAAAA==|c2VhbGVk|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const OFF: &str = "2.AQEBAQEBAQEBAQEBAQEBAQ==|b2Zm|AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";

    fn at(hours: i64) -> NaiveDateTime {
        chrono::DateTime::from_timestamp(1_790_000_000, 0).unwrap().naive_utc() + TimeDelta::hours(hours)
    }

    async fn family(conn: &DbConn) -> (Organization, User) {
        let org = Organization::new("Rivera family".to_owned(), "owner@example.test", None, None);
        org.save(conn).await.unwrap();
        let mut owner = User::new(&format!("owner-{}@example.test", crate::util::get_uuid()), None);
        owner.save(conn).await.unwrap();
        (org, owner)
    }

    fn link(org: &Organization, owner: &User, token: &str, now: NaiveDateTime) -> FamilyLink {
        FamilyLink::new(org.uuid.clone(), token, SEALED.to_owned(), false, 7, owner.uuid.clone(), None, now)
    }

    #[test]
    fn a_token_is_32_random_bytes_in_base64url() {
        assert!(valid_family_link_token(TOKEN));
        assert!(valid_family_link_token(OTHER));
        for bad in ["", "short", &format!("{TOKEN}A"), &TOKEN.replace('G', "+"), &format!("{}=", &TOKEN[..42])] {
            assert!(!valid_family_link_token(bad), "{bad}");
        }
    }

    #[test]
    fn sealed_settings_must_look_encrypted() {
        assert!(valid_sealed_settings(SEALED));
        assert!(valid_sealed_settings(OFF));
        for bad in ["", "plain", "2.a|b", "2.AAAA|!!|AAAA", &format!("2.AAAA|{}|AAAA", "QUFB".repeat(600))] {
            assert!(!valid_sealed_settings(bad), "{}", &bad[..bad.len().min(40)]);
        }
    }

    /// The database holds the token's hash and the sealed settings as the
    /// browser sent them, and never the token.
    #[rocket::async_test]
    async fn the_token_is_kept_only_as_a_hash() {
        let conn = DbPool::for_test().await;
        let (org, owner) = family(&conn).await;
        link(&org, &owner, TOKEN, at(0)).save(&conn).await.unwrap();

        let kept = FamilyLink::find(&org.uuid, &conn).await.unwrap();
        assert_eq!(kept.token_hash.as_deref(), Some(super::super::token_hash(TOKEN).as_str()));
        assert_eq!(kept.sealed, SEALED);
        let every_column = format!("{kept:?}");
        assert!(!every_column.contains(TOKEN), "the token itself is nowhere in the row");
        assert!(kept.matches(TOKEN));
        assert!(!kept.matches(OTHER));
    }

    #[rocket::async_test]
    async fn a_link_works_until_it_ends() {
        let conn = DbPool::for_test().await;
        let (org, owner) = family(&conn).await;
        link(&org, &owner, TOKEN, at(0)).save(&conn).await.unwrap();

        assert!(FamilyLink::live_for_token(&org.uuid, TOKEN, at(0), &conn).await.is_some());
        assert!(FamilyLink::live_for_token(&org.uuid, TOKEN, at(7 * 24 - 1), &conn).await.is_some());
        assert!(FamilyLink::live_for_token(&org.uuid, TOKEN, at(7 * 24), &conn).await.is_none(), "it ended");
        assert!(FamilyLink::live_for_token(&org.uuid, TOKEN, at(30 * 24), &conn).await.is_none());
    }

    #[rocket::async_test]
    async fn replacing_stops_the_old_token_at_once_and_off_stops_every_token() {
        let conn = DbPool::for_test().await;
        let (org, owner) = family(&conn).await;
        link(&org, &owner, TOKEN, at(0)).save(&conn).await.unwrap();

        // Replaced: the old token stops, the new one works.
        link(&org, &owner, OTHER, at(1)).save(&conn).await.unwrap();
        assert!(FamilyLink::live_for_token(&org.uuid, TOKEN, at(1), &conn).await.is_none());
        assert!(FamilyLink::live_for_token(&org.uuid, OTHER, at(1), &conn).await.is_some());

        // Off: nothing works, and the sealed settings say so.
        let mut off = FamilyLink::find(&org.uuid, &conn).await.unwrap();
        off.turn_off(OFF.to_owned());
        off.save(&conn).await.unwrap();
        let kept = FamilyLink::find(&org.uuid, &conn).await.unwrap();
        assert_eq!((kept.token_hash.as_deref(), kept.expires_at, kept.automatic), (None, None, false));
        assert_eq!(kept.sealed, OFF);
        for token in [TOKEN, OTHER] {
            assert!(!kept.matches(token));
            assert!(FamilyLink::live_for_token(&org.uuid, token, at(1), &conn).await.is_none());
        }
    }

    /// No link, a wrong token, a replaced one, one that ended, and one that's
    /// off all come back as the same None.
    #[rocket::async_test]
    async fn every_bad_token_gets_the_same_answer() {
        let conn = DbPool::for_test().await;
        let (org, owner) = family(&conn).await;
        let (other_family, _) = family(&conn).await;
        link(&org, &owner, TOKEN, at(0)).save(&conn).await.unwrap();
        link(&org, &owner, OTHER, at(0)).save(&conn).await.unwrap();

        let answers = [
            FamilyLink::live_for_token(&other_family.uuid, OTHER, at(0), &conn).await.map(|l| l.org_uuid),
            FamilyLink::live_for_token(&org.uuid, "not-a-token", at(0), &conn).await.map(|l| l.org_uuid),
            FamilyLink::live_for_token(&org.uuid, TOKEN, at(0), &conn).await.map(|l| l.org_uuid),
            FamilyLink::live_for_token(&org.uuid, OTHER, at(8 * 24), &conn).await.map(|l| l.org_uuid),
        ];
        assert!(answers.iter().all(Option::is_none), "{answers:?}");
        let mut off = FamilyLink::find(&org.uuid, &conn).await.unwrap();
        off.turn_off(OFF.to_owned());
        off.save(&conn).await.unwrap();
        assert!(FamilyLink::live_for_token(&org.uuid, OTHER, at(0), &conn).await.is_none());
    }

    #[rocket::async_test]
    async fn no_thanks_is_kept_for_the_account() {
        let conn = DbPool::for_test().await;
        let (_, owner) = family(&conn).await;
        assert!(!LegacyContactSuggestion::dismissed(&owner.uuid, &conn).await);
        LegacyContactSuggestion::dismiss(&owner.uuid, at(0), &conn).await.unwrap();
        LegacyContactSuggestion::dismiss(&owner.uuid, at(1), &conn).await.unwrap();
        assert!(LegacyContactSuggestion::dismissed(&owner.uuid, &conn).await);
    }
}
