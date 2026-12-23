// Keykeeper: script access. A token reads only its grants: copies of chosen
// fields of chosen items, encrypted by an admin's app with a token key the
// server never sees (derived from the token's seed, which only the admin's
// browser and the script have). The server keeps a hash of the token's auth
// secret, the token key sealed with the organization key (so apps that hold
// that key can refresh copies), and every read. See docs/script-access.md in
// the meta repo.

use std::net::IpAddr;

use chrono::{NaiveDateTime, Utc};
use diesel::prelude::*;
use ipnet::IpNet;

use crate::{
    api::{ApiResult, EmptyResult},
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{script_grants, script_reads, script_tokens},
        write_locked,
    },
    error::MapResult,
    util::get_uuid,
};

use super::{CipherId, OrganizationId, UserId};

#[derive(Identifiable, Queryable, Insertable, AsChangeset, Clone)]
#[diesel(table_name = script_tokens)]
#[diesel(treat_none_as_null = true)]
#[diesel(primary_key(uuid))]
pub struct ScriptToken {
    pub uuid: String,
    pub org_uuid: OrganizationId,
    pub name: String,
    pub created_by: UserId,
    pub created_at: NaiveDateTime,
    pub expires_at: NaiveDateTime,
    pub revoked_at: Option<NaiveDateTime>,
    pub auth_hash: String,
    pub networks: String,
    pub sealed_key: String,
    pub last_used_at: Option<NaiveDateTime>,
    pub last_used_ip: Option<String>,
}

#[derive(Identifiable, Queryable, Insertable, AsChangeset, Clone)]
#[diesel(table_name = script_grants)]
#[diesel(primary_key(token_uuid, cipher_uuid))]
pub struct ScriptGrant {
    pub token_uuid: String,
    pub cipher_uuid: CipherId,
    pub copy: String,
    pub revision: String,
    pub sealed_spec: String,
}

#[derive(Identifiable, Queryable, Insertable)]
#[diesel(table_name = script_reads)]
#[diesel(primary_key(uuid))]
pub struct ScriptRead {
    pub uuid: String,
    pub token_uuid: String,
    pub cipher_uuid: Option<CipherId>,
    pub read_at: NaiveDateTime,
    pub ip: String,
    pub allowed: bool,
    pub reason: String,
}

/// The networks a token may be used from: IP ranges, or plain addresses as
/// one-address ranges. Empty means anywhere.
pub fn parse_networks(list: &[String]) -> Result<Vec<IpNet>, String> {
    if list.len() > 20 {
        return Err("At most 20 networks".into());
    }
    list.iter()
        .map(|entry| {
            let entry = entry.trim();
            entry
                .parse::<IpNet>()
                .or_else(|_| entry.parse::<IpAddr>().map(IpNet::from))
                .map(|net| net.trunc())
                .map_err(|_| format!("{entry} isn't an IP address or range, like 203.0.113.0/24"))
        })
        .collect()
}

impl ScriptToken {
    pub fn networks(&self) -> Vec<IpNet> {
        let list: Vec<String> = serde_json::from_str(&self.networks).unwrap_or_default();
        parse_networks(&list).unwrap_or_default()
    }

    /// Whether a request from this address may use the token.
    pub fn allows(&self, ip: &IpAddr) -> bool {
        let networks = self.networks();
        networks.is_empty() || networks.iter().any(|net| net.contains(ip))
    }

    /// Whether it still works: not revoked and not expired.
    pub fn is_live(&self, now: NaiveDateTime) -> bool {
        self.revoked_at.is_none() && now < self.expires_at
    }

    pub async fn insert(&self, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::insert_into(script_tokens::table).values(self).execute(conn).map_res("Error saving a script token")
        })
        .await
    }

    /// Notes that a script used it, from `ip`: those two columns only, so a
    /// revocation at the same moment stays, whatever the script's request
    /// read of the token before it.
    pub async fn mark_used(&self, ip: &str, conn: &DbConn) -> EmptyResult {
        let (uuid, ip, now) = (self.uuid.clone(), ip.to_owned(), Utc::now().naive_utc());
        conn.run(move |conn| {
            diesel::update(script_tokens::table.filter(script_tokens::uuid.eq(uuid)))
                .set((script_tokens::last_used_at.eq(Some(now)), script_tokens::last_used_ip.eq(Some(ip))))
                .execute(conn)
                .map_res("Error saving a script token")
        })
        .await
    }

    pub async fn find(uuid: &str, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| script_tokens::table.filter(script_tokens::uuid.eq(uuid)).first::<Self>(conn).ok()).await
    }

    pub async fn find_by_org(org_uuid: &OrganizationId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            script_tokens::table
                .filter(script_tokens::org_uuid.eq(org_uuid))
                .order(script_tokens::created_at.desc())
                .load::<Self>(conn)
                .unwrap_or_default()
        })
        .await
    }

    /// Revokes it: it stops working at once, and its copies are deleted, in
    /// one transaction that holds the token's lock (`write_locked`,
    /// `lock_token`). A grant written at the same moment
    /// (`ScriptGrant::write`) comes before it, and goes with the others, or
    /// after it, and finds the token revoked. A token revoked already keeps
    /// when it was.
    pub async fn revoke(&mut self, conn: &DbConn) -> EmptyResult {
        let now = Utc::now().naive_utc();
        self.revoked_at = self.revoked_at.or(Some(now));
        let uuid = self.uuid.clone();
        conn.run(move |conn| {
            write_locked(conn, lock_token(&uuid), |conn| {
                diesel::update(
                    script_tokens::table
                        .filter(script_tokens::uuid.eq(&uuid))
                        .filter(script_tokens::revoked_at.is_null()),
                )
                .set(script_tokens::revoked_at.eq(Some(now)))
                .execute(conn)?;
                diesel::delete(script_grants::table.filter(script_grants::token_uuid.eq(&uuid))).execute(conn)?;
                Ok(())
            })
            .map_res("Error revoking a script token")
        })
        .await
    }
}

/// The lock a token's grants and its revocation take on PostgreSQL
/// (`write_locked`): the token's own row, locked for update, so they go one
/// at a time. On SQLite the transaction holds the write lock already.
fn lock_token(token: &str) -> impl FnOnce(&mut DbConnInner) -> QueryResult<()> + '_ {
    move |conn| {
        #[cfg(not(postgresql))]
        let _ = token;
        match conn {
            #[cfg(postgresql)]
            DbConnInner::Postgresql(conn) => script_tokens::table
                .filter(script_tokens::uuid.eq(token))
                .select(script_tokens::uuid)
                .for_update()
                .first::<String>(conn)
                .optional()
                .map(drop),
            #[cfg(sqlite)]
            DbConnInner::Sqlite(_) => Ok(()),
        }
    }
}

/// What writing a grant may do (`ScriptGrant::write`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantWrite {
    /// Adding the item to the token, or changing which of its fields the
    /// token gets, which an admin confirmed: the grant is added, or written
    /// over the one there is.
    Add,
    /// Refreshing the copy of a grant that's there (an editor's app, or an
    /// admin's refreshing it as it was): never added, so a grant removed
    /// meanwhile stays removed.
    Refresh,
}

/// What writing a grant did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantWritten {
    Saved,
    /// The token was revoked, or ran out: nothing was written.
    TokenGone,
    /// A refresh of a grant that isn't there (anymore): nothing was written.
    NotGranted,
    /// Adding it would take the token past its most items.
    Full,
}

impl ScriptGrant {
    /// Writes it, `how` its caller may, while its token still works, in one
    /// transaction that holds the token's lock (`write_locked`, `lock_token`):
    /// the token is read again under it, so a revocation at the same moment
    /// comes first and nothing is written, or comes after and deletes it with
    /// the others. A refresh only writes over a grant that's there, so an
    /// admin's removal is never undone by a copy refreshed from before it. An
    /// item added past `max` items is refused.
    pub async fn write(&self, how: GrantWrite, max: usize, conn: &DbConn) -> ApiResult<GrantWritten> {
        conn.run(move |conn| {
            write_locked(conn, lock_token(&self.token_uuid), |conn| {
                let token = script_tokens::table
                    .filter(script_tokens::uuid.eq(&self.token_uuid))
                    .first::<ScriptToken>(conn)
                    .optional()?;
                if !token.is_some_and(|t| t.is_live(Utc::now().naive_utc())) {
                    return Ok(GrantWritten::TokenGone);
                }
                let this = script_grants::table
                    .filter(script_grants::token_uuid.eq(&self.token_uuid))
                    .filter(script_grants::cipher_uuid.eq(&self.cipher_uuid));
                if how == GrantWrite::Refresh {
                    let written = diesel::update(this).set(self).execute(conn)?;
                    return Ok(if written == 0 {
                        GrantWritten::NotGranted
                    } else {
                        GrantWritten::Saved
                    });
                }
                if !diesel::select(diesel::dsl::exists(this)).get_result::<bool>(conn)? {
                    let granted = script_grants::table
                        .filter(script_grants::token_uuid.eq(&self.token_uuid))
                        .count()
                        .get_result::<i64>(conn)?;
                    if usize::try_from(granted).unwrap_or(usize::MAX) >= max {
                        return Ok(GrantWritten::Full);
                    }
                }
                crate::on_its_database!(
                    conn,
                    diesel::insert_into(script_grants::table)
                        .values(self)
                        .on_conflict((script_grants::token_uuid, script_grants::cipher_uuid))
                        .do_update()
                        .set(self)
                        .execute(conn)
                )?;
                Ok(GrantWritten::Saved)
            })
            .map_res("Error saving a script grant")
        })
        .await
    }

    pub async fn find(token_uuid: &str, cipher_uuid: &CipherId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| {
            script_grants::table
                .filter(script_grants::token_uuid.eq(token_uuid))
                .filter(script_grants::cipher_uuid.eq(cipher_uuid))
                .first::<Self>(conn)
                .ok()
        })
        .await
    }

    pub async fn find_for_token(token_uuid: &str, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            script_grants::table.filter(script_grants::token_uuid.eq(token_uuid)).load::<Self>(conn).unwrap_or_default()
        })
        .await
    }

    pub async fn find_for_cipher(cipher_uuid: &CipherId, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            script_grants::table
                .filter(script_grants::cipher_uuid.eq(cipher_uuid))
                .load::<Self>(conn)
                .unwrap_or_default()
        })
        .await
    }

    pub async fn delete(token_uuid: &str, cipher_uuid: &CipherId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(
                script_grants::table
                    .filter(script_grants::token_uuid.eq(token_uuid))
                    .filter(script_grants::cipher_uuid.eq(cipher_uuid)),
            )
            .execute(conn)
            .map_res("Error deleting a script grant")
        })
        .await
    }
}

impl ScriptRead {
    pub async fn record(
        token_uuid: &str,
        cipher_uuid: Option<&CipherId>,
        ip: &IpAddr,
        allowed: bool,
        reason: &str,
        conn: &DbConn,
    ) -> EmptyResult {
        let read = Self {
            uuid: get_uuid(),
            token_uuid: token_uuid.to_owned(),
            cipher_uuid: cipher_uuid.cloned(),
            read_at: Utc::now().naive_utc(),
            ip: ip.to_string(),
            allowed,
            reason: reason.to_owned(),
        };
        conn.run(move |conn| {
            diesel::insert_into(script_reads::table).values(&read).execute(conn).map_res("Error logging a script read")
        })
        .await
    }

    /// The newest reads of a token, newest first.
    pub async fn recent(token_uuid: &str, limit: i64, conn: &DbConn) -> Vec<Self> {
        conn.run(move |conn| {
            script_reads::table
                .filter(script_reads::token_uuid.eq(token_uuid))
                .order(script_reads::read_at.desc())
                .limit(limit)
                .load::<Self>(conn)
                .unwrap_or_default()
        })
        .await
    }

    /// Whether the token was used from this address before.
    pub async fn seen_from(token_uuid: &str, ip: &str, conn: &DbConn) -> bool {
        conn.run(move |conn| {
            script_reads::table
                .filter(script_reads::token_uuid.eq(token_uuid))
                .filter(script_reads::ip.eq(ip))
                .filter(script_reads::allowed.eq(true))
                .count()
                .get_result::<i64>(conn)
                .unwrap_or(0)
                > 0
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_networks_as_ranges_or_single_addresses() {
        let nets = parse_networks(&["203.0.113.7".into(), "198.51.100.0/24".into(), "2001:db8::/32".into()]).unwrap();
        let addr = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(nets[0].contains(&addr("203.0.113.7")));
        assert!(!nets[0].contains(&addr("203.0.113.8")));
        assert!(nets[1].contains(&addr("198.51.100.200")));
        assert!(nets[2].contains(&addr("2001:db8::1")));
    }

    #[test]
    fn refuses_what_isnt_a_network() {
        assert!(parse_networks(&["office".into()]).is_err());
        assert!(parse_networks(&["300.1.1.1".into()]).is_err());
        assert!(parse_networks(&vec!["10.0.0.1".to_owned(); 21]).is_err());
    }
}

/// Writing a token's grants while another request removes one, or revokes
/// the token.
#[cfg(test)]
mod race_tests {
    use super::*;
    use crate::db::{
        DbPool,
        models::{Cipher, Organization},
    };

    /// How long the other request takes to commit: far longer than a write
    /// takes, and far less than SQLite's busy timeout (5 seconds).
    const ANOTHER_WRITE: std::time::Duration = std::time::Duration::from_millis(300);
    const MOST: usize = 50;

    /// A live token of an organization, and two of its items.
    async fn token_and_items(conn: &DbConn) -> (ScriptToken, CipherId, CipherId) {
        let org = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
        org.save(conn).await.unwrap();
        let mut items = Vec::new();
        for name in ["cm91dGVy", "cHJpbnRlcg=="] {
            let mut item = Cipher::new(1, format!("2.{name}|{name}|bWFj"));
            item.organization_uuid = Some(org.uuid.clone());
            item.save(conn).await.unwrap();
            items.push(item.uuid);
        }
        let now = Utc::now().naive_utc();
        let token = ScriptToken {
            uuid: get_uuid(),
            org_uuid: org.uuid.clone(),
            name: "Backups".to_owned(),
            created_by: UserId::from("owner".to_owned()),
            created_at: now,
            expires_at: now + chrono::TimeDelta::days(30),
            revoked_at: None,
            auth_hash: "aGFzaA==".to_owned(),
            networks: "[]".to_owned(),
            sealed_key: "2.a2V5|a2V5|bWFj".to_owned(),
            last_used_at: None,
            last_used_ip: None,
        };
        token.insert(conn).await.unwrap();
        let second = items.pop().unwrap();
        (token, items.pop().unwrap(), second)
    }

    fn grant(token: &ScriptToken, item: &CipherId, copy: &str) -> ScriptGrant {
        ScriptGrant {
            token_uuid: token.uuid.clone(),
            cipher_uuid: item.clone(),
            copy: copy.to_owned(),
            revision: "2026-12-23T00:00:00.000000Z".to_owned(),
            sealed_spec: "2.c3BlYw==|c3BlYw==|bWFj".to_owned(),
        }
    }

    /// An editor's app refreshes a grant's copy, which it found there, and an
    /// admin removes the item from the token before the copy is written: the
    /// refresh is refused, and the item stays out of the token. Before, the
    /// refresh found no grant to write over, so it added it back, copy and
    /// all.
    async fn a_refresh_after_a_removal(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let (token, item, _) = token_and_items(&conn).await;
        assert_eq!(
            grant(&token, &item, "Zmlyc3Q=").write(GrantWrite::Add, MOST, &conn).await.unwrap(),
            GrantWritten::Saved
        );

        // The refresh's request has read the grant: the editor may refresh it.
        assert!(ScriptGrant::find(&token.uuid, &item, &conn).await.is_some());
        ScriptGrant::delete(&token.uuid, &item, &conn).await.unwrap();
        let refreshed = grant(&token, &item, "c2Vjb25k").write(GrantWrite::Refresh, MOST, &conn).await;
        assert_eq!(refreshed.map_err(|e| e.message().to_owned()), Ok(GrantWritten::NotGranted));
        assert!(ScriptGrant::find(&token.uuid, &item, &conn).await.is_none(), "the removal stays");
    }

    crate::on_each_database!(a_refresh_never_undoes_a_removal, 2, a_refresh_after_a_removal);

    /// An admin adds an item to a token while another admin revokes it: the
    /// revocation has written and hasn't committed yet when the grant comes.
    /// The grant waits for it, finds the token revoked, and writes nothing.
    /// Before, it was added after the revocation had deleted the others, so a
    /// revoked token kept a copy.
    async fn an_item_added_as_its_token_is_revoked(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let (token, first, second) = token_and_items(&conn).await;
        assert_eq!(
            grant(&token, &first, "Zmlyc3Q=").write(GrantWrite::Add, MOST, &conn).await.unwrap(),
            GrantWritten::Saved
        );

        let other = pool.another_request().await;
        token.clone().revoke(&other).await.unwrap();
        let committed = other.commit_after(ANOTHER_WRITE);
        let added = grant(&token, &second, "c2Vjb25k").write(GrantWrite::Add, MOST, &conn).await;
        committed.await.unwrap();
        assert_eq!(added.map_err(|e| e.message().to_owned()), Ok(GrantWritten::TokenGone));
        assert!(ScriptGrant::find_for_token(&token.uuid, &conn).await.is_empty(), "a revoked token keeps no copy");
        assert!(ScriptToken::find(&token.uuid, &conn).await.unwrap().revoked_at.is_some());
    }

    crate::on_each_database!(an_item_added_while_its_token_is_revoked, 2, an_item_added_as_its_token_is_revoked);

    /// A script's read had found its token working, and the token is revoked
    /// before the read notes that it was used: the token stays revoked.
    /// Before, the note wrote back the whole token as the read found it, and
    /// the revocation was undone.
    async fn a_use_noted_after_a_revocation(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let (token, _, _) = token_and_items(&conn).await;

        // The script's request read the token before the revocation.
        let read = ScriptToken::find(&token.uuid, &conn).await.unwrap();
        token.clone().revoke(&conn).await.unwrap();
        read.mark_used("203.0.113.7", &conn).await.unwrap();
        let kept = ScriptToken::find(&token.uuid, &conn).await.unwrap();
        assert!(kept.revoked_at.is_some(), "the token stays revoked");
        assert_eq!(kept.last_used_ip.as_deref(), Some("203.0.113.7"));
    }

    crate::on_each_database!(a_use_never_undoes_a_revocation, 2, a_use_noted_after_a_revocation);
}
