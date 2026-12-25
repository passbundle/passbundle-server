// Keykeeper: "No thanks" to the vault page's reminder that nothing gets this
// person back in if they forget their master password. See DESIGN.md, "Nobody
// signs up without a way back in, or being told", in the meta repo.

use chrono::NaiveDateTime;
use diesel::prelude::*;

use super::UserId;
use crate::{
    api::{ApiResult, EmptyResult},
    db::{DbConn, keykeeper_schema::way_back_reminders},
    error::MapResult,
};

pub struct WayBackReminder;

impl WayBackReminder {
    pub async fn dismissed(user_uuid: &UserId, conn: &DbConn) -> ApiResult<bool> {
        conn.run(move |conn| {
            way_back_reminders::table
                .find(user_uuid)
                .count()
                .get_result::<i64>(conn)
                .map(|n| n > 0)
                .map_res("Error reading the answer to the reminder")
        })
        .await
    }

    /// Said once, it stays said, on every device.
    pub async fn dismiss(user_uuid: &UserId, now: NaiveDateTime, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            crate::on_its_database!(
                conn,
                diesel::insert_into(way_back_reminders::table)
                    .values((way_back_reminders::user_uuid.eq(user_uuid), way_back_reminders::dismissed_at.eq(now)))
                    .on_conflict(way_back_reminders::user_uuid)
                    .do_nothing()
                    .execute(conn)
            )
            .map(|_| ())
            .map_res("Error saving the answer to the reminder")
        })
        .await
    }
}
