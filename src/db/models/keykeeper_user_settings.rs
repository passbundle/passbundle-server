// Keykeeper: settings that follow someone to each of their devices, such as
// the password generator's. Apps encrypt them with the account's key, so the
// server keeps a ciphertext it can't read and only checks its shape. See
// DESIGN.md, "Generator settings".

use chrono::{NaiveDateTime, Utc};
use diesel::prelude::*;

use crate::{
    db::{DbConn, keykeeper_schema::keykeeper_user_settings},
    error::MapResult,
};

use super::{SignedIn, UserId};

/// The longest encrypted settings the server keeps: generator settings are
/// well under 2 KB encrypted, with room for more settings later.
pub const MAX_SETTINGS: usize = 16 * 1024;

/// Encrypted with a symmetric key as upstream does: `2.<iv>|<data>|<mac>`.
pub fn valid_settings(data: &str) -> bool {
    encrypted_within(data, MAX_SETTINGS)
}

/// Encrypted with a symmetric key as upstream does (`2.<iv>|<data>|<mac>`),
/// and at most `max` characters: what the server keeps of something under an
/// account's key that it can't read (these settings, and when items were last
/// used, keykeeper_last_used).
pub fn encrypted_within(data: &str, max: usize) -> bool {
    if data.len() > max {
        return false;
    }
    let Some(parts) = data.strip_prefix("2.") else {
        return false;
    };
    let parts: Vec<&str> = parts.split('|').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && data_encoding::BASE64.decode(p.as_bytes()).is_ok())
}

#[derive(Identifiable, Queryable, Insertable)]
#[diesel(table_name = keykeeper_user_settings)]
#[diesel(primary_key(user_uuid))]
pub struct UserSettings {
    pub user_uuid: UserId,
    pub data: String,
    pub revision_date: NaiveDateTime,
}

impl UserSettings {
    /// Someone's settings, or none saved. A database error is an error, not
    /// "none": an app given none saves its own over the account's.
    pub async fn find(user: &UserId, conn: &DbConn) -> Result<Option<Self>, crate::error::Error> {
        let user = user.clone();
        conn.run(move |conn| {
            keykeeper_user_settings::table
                .filter(keykeeper_user_settings::user_uuid.eq(user))
                .first::<Self>(conn)
                .optional()
                .map_res("Error reading settings")
        })
        .await
    }

    /// Replaces someone's settings with these, already checked: inserted, or
    /// written over the ones saved, in one statement. Two first saves at once
    /// (from two of their devices) can't both insert: the second waits for
    /// the first, and is written over it, as one after the other would be.
    /// They're under the account's key, so from a session they're saved only
    /// if it hasn't ended since it signed in (keykeeper_stale_saves).
    pub async fn save(
        user: &UserId,
        signed_in: Option<&SignedIn>,
        data: &str,
        conn: &DbConn,
    ) -> Result<Self, crate::error::Error> {
        let row = Self {
            user_uuid: user.clone(),
            data: data.to_owned(),
            revision_date: Utc::now().naive_utc(),
        };
        let saved = &row;
        super::write_signed_in(
            signed_in,
            conn,
            "Error saving settings",
            |_| Ok(()),
            |conn| {
                crate::on_its_database!(
                    conn,
                    diesel::insert_into(keykeeper_user_settings::table)
                        .values(saved)
                        .on_conflict(keykeeper_user_settings::user_uuid)
                        .do_update()
                        .set((
                            keykeeper_user_settings::data.eq(&saved.data),
                            keykeeper_user_settings::revision_date.eq(saved.revision_date),
                        ))
                        .execute(conn)
                )
                .map(drop)
            },
        )
        .await?;
        Ok(row)
    }

    /// Forgets someone's settings, in the caller's transaction, which saves
    /// their account's new key (keykeeper_whole_saves): no app of theirs can
    /// read them anymore. The next app to save writes them anew.
    pub fn forget(user: &UserId, conn: &mut crate::db::DbConnInner) -> QueryResult<()> {
        diesel::delete(keykeeper_user_settings::table.filter(keykeeper_user_settings::user_uuid.eq(user)))
            .execute(conn)
            .map(drop)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_encrypted_settings_are_kept() {
        assert!(valid_settings("2.UFFSU1RVVldYWVpbXF1eXw==|eyJsZW5ndGgiOjIwfQ==|bWFj"));
        assert!(!valid_settings(r#"{"length":20}"#));
        assert!(!valid_settings("2.only|two"));
        assert!(!valid_settings("2.UFFSU1RVVldYWVpbXF1eXw==||bWFj"));
        assert!(!valid_settings("2.not base64!|YQ==|YQ=="));
        assert!(!valid_settings(&format!("2.YQ==|{}|YQ==", "A".repeat(MAX_SETTINGS))));
    }
}

/// Saving settings while another request saves them.
#[cfg(test)]
mod race_tests {
    use super::*;
    use crate::db::{DbPool, models::User};

    /// How long the other request takes to commit its save: far longer than
    /// a save takes, and far less than SQLite's busy timeout (5 seconds).
    const ANOTHER_SAVE: std::time::Duration = std::time::Duration::from_millis(300);

    const FIRST: &str = "2.Zmlyc3Q=|Zmlyc3Q=|bWFj";
    const SECOND: &str = "2.c2Vjb25k|c2Vjb25k|bWFj";

    /// Someone's settings saved for the first time from two of their devices
    /// at once: one save has written them and hasn't committed yet when the
    /// other comes. The second waits for the first and is saved over it, as
    /// saves one after the other are, instead of failing with "Error saving
    /// settings": on PostgreSQL, both found nothing to update, both inserted,
    /// and the second met the first's key.
    async fn two_first_saves_at_once(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let mut ana = User::new("ana@example.test", None);
        ana.save(&conn).await.unwrap();

        let other = pool.another_request().await;
        UserSettings::save(&ana.uuid, None, FIRST, &other).await.unwrap();
        let committed = other.commit_after(ANOTHER_SAVE);
        let saved = UserSettings::save(&ana.uuid, None, SECOND, &conn).await;
        committed.await.unwrap();
        assert_eq!(
            saved.map(|row| row.data).map_err(|e| e.message().to_owned()),
            Ok(SECOND.to_owned()),
            "the second save waits for the first, and is saved"
        );
        let kept = UserSettings::find(&ana.uuid, &conn).await.unwrap().expect("her settings");
        assert_eq!(kept.data, SECOND);
    }

    crate::on_each_database!(two_first_saves, 2, two_first_saves_at_once);
}
