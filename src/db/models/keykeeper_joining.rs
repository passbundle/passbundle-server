// Keykeeper: how people join an organization. Whether someone who accepts an
// invitation is confirmed automatically, by an owner's or admin's unlocked
// app in the background (the server never holds the organization's key, so it
// can't do it itself), and how long an invitation lasts.
//
// An organization's own setting wins; without one it follows its MSP's
// default, and outside an MSP the server's: confirmed automatically, and
// invitations last INVITATION_EXPIRATION_HOURS. See DESIGN.md, "Joining".

use diesel::prelude::*;

use crate::{
    CONFIG,
    api::EmptyResult,
    db::{
        DbConn, DbConnInner,
        keykeeper_schema::{msp_joining, org_joining, sign_up_invitations},
    },
    error::MapResult,
};

use super::{MembershipId, MspClient, MspId, OrganizationId};

/// Whether someone waiting to join gets in without an owner or admin
/// approving them: the organization confirms automatically, and if they
/// joined with the install command, the command is limited to the
/// organization's email domains. A command without domains can be copied off
/// any machine it ran on and used with any account, so those joins wait for
/// approval. See DESIGN.md, "Onboarding through the RMM".
///
/// Someone only the directory invited (provisioning) waits for an owner or
/// admin to let them in, unless they joined with a command limited to email
/// domains: nothing an app can check vouches for the directory's choice. See
/// DESIGN.md, "Provisioning from Entra ID".
///
/// Someone the organization removed, back with a command they kept, waits
/// for an admin too, until the organization's own people invite them again
/// (DESIGN.md, "Offboarding").
pub async fn confirms_automatically(org_auto_confirm: bool, member: &super::Membership, conn: &DbConn) -> bool {
    if !org_auto_confirm || super::RemovedMember::exists(&member.org_uuid, &member.user_uuid, conn).await {
        return false;
    }
    if super::MspEnrollmentJoin::exists_for(&member.uuid, conn).await {
        return !super::EnrollmentDomains::for_org(&member.org_uuid, conn).await.is_empty();
    }
    !super::ScimUser::awaits_let_in(member, conn).await
}

/// The organization's invitation an account was made from, by its membership.
/// Someone who closed the tab before they had joined is still only invited,
/// and their apps say so (`waiting_to_join`), for this invitation and no
/// other: anyone can invite any address, and name the organization as they
/// like, so one nobody answered shows nothing in anyone's vault. See
/// DESIGN.md, "Joining".
pub struct SignUpInvitation;

impl SignUpInvitation {
    /// Written in the transaction that makes the account, from the
    /// invitation's own signed token. An invitation canceled meanwhile has no
    /// membership, so it makes no account.
    pub fn record(id: &MembershipId, conn: &mut DbConnInner) -> QueryResult<()> {
        diesel::insert_into(sign_up_invitations::table)
            .values(sign_up_invitations::membership_uuid.eq(id))
            .execute(conn)
            .map(|_: usize| ())
    }

    pub async fn is(id: &MembershipId, conn: &DbConn) -> bool {
        let id = id.clone();
        conn.run(move |conn| sign_up_invitations::table.find(id).count().first::<i64>(conn).is_ok_and(|n| n > 0)).await
    }
}

/// Invitations last between an hour and 30 days.
pub const INVITE_HOURS: std::ops::RangeInclusive<i32> = 1..=720;

/// A joining setting, wherever it comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Joining {
    pub auto_confirm: bool,
    pub invite_hours: i32,
}

impl Joining {
    /// The server's: confirmed automatically, and its configured invitation lifetime.
    pub fn server_default() -> Self {
        Self {
            auto_confirm: true,
            invite_hours: i32::from(CONFIG.invitation_expiration_hours()),
        }
    }
}

/// An organization's own setting, which its MSP's default doesn't change.
#[derive(Identifiable, Queryable, Insertable, AsChangeset)]
#[diesel(table_name = org_joining)]
#[diesel(primary_key(org_uuid))]
pub struct OrgJoining {
    pub org_uuid: OrganizationId,
    pub auto_confirm: bool,
    pub invite_hours: i32,
}

/// An MSP's default for its clients.
#[derive(Identifiable, Queryable, Insertable, AsChangeset)]
#[diesel(table_name = msp_joining)]
#[diesel(primary_key(msp_uuid))]
pub struct MspJoining {
    pub msp_uuid: MspId,
    pub auto_confirm: bool,
    pub invite_hours: i32,
}

impl OrgJoining {
    pub fn new(org_uuid: OrganizationId, joining: Joining) -> Self {
        Self {
            org_uuid,
            auto_confirm: joining.auto_confirm,
            invite_hours: joining.invite_hours,
        }
    }

    pub async fn find(org_uuid: &OrganizationId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| org_joining::table.filter(org_joining::org_uuid.eq(org_uuid)).first::<Self>(conn).ok())
            .await
    }

    /// Saves it in place of the organization's setting, in one statement
    /// (ON CONFLICT DO UPDATE), so nobody joining at that moment finds the
    /// organization without its setting, and two saves at once never meet.
    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            crate::on_its_database!(
                conn,
                diesel::insert_into(org_joining::table)
                    .values(self)
                    .on_conflict(org_joining::org_uuid)
                    .do_update()
                    .set(self)
                    .execute(conn)
            )
            .map_res("Error saving how people join")
        })
        .await
    }

    /// Puts the organization back on its MSP's default, or the server's.
    pub async fn delete(org_uuid: &OrganizationId, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            diesel::delete(org_joining::table.filter(org_joining::org_uuid.eq(org_uuid)))
                .execute(conn)
                .map(|_| ())
                .map_res("Error resetting how people join")
        })
        .await
    }
}

impl MspJoining {
    pub fn new(msp_uuid: MspId, joining: Joining) -> Self {
        Self {
            msp_uuid,
            auto_confirm: joining.auto_confirm,
            invite_hours: joining.invite_hours,
        }
    }

    pub async fn find(msp_uuid: &MspId, conn: &DbConn) -> Option<Self> {
        conn.run(move |conn| msp_joining::table.filter(msp_joining::msp_uuid.eq(msp_uuid)).first::<Self>(conn).ok())
            .await
    }

    /// Saves it in place of the MSP's default, in one statement, as
    /// `OrgJoining::save` does.
    pub async fn save(&self, conn: &DbConn) -> EmptyResult {
        conn.run(move |conn| {
            crate::on_its_database!(
                conn,
                diesel::insert_into(msp_joining::table)
                    .values(self)
                    .on_conflict(msp_joining::msp_uuid)
                    .do_update()
                    .set(self)
                    .execute(conn)
            )
            .map_res("Error saving the MSP's joining default")
        })
        .await
    }

    pub fn joining(&self) -> Joining {
        Joining {
            auto_confirm: self.auto_confirm,
            invite_hours: self.invite_hours,
        }
    }
}

/// Where an organization's setting comes from.
pub enum JoiningSource {
    /// Its own, set in its admin console or by an MSP admin for this client.
    Own,
    /// Its MSP's default.
    Msp,
    /// The server's: the organization isn't an MSP's client.
    Server,
}

/// The MSP's default: its own, or the server's until it sets one.
pub async fn msp_default(msp_uuid: &MspId, conn: &DbConn) -> Joining {
    MspJoining::find(msp_uuid, conn).await.map_or_else(Joining::server_default, |d| d.joining())
}

/// The setting in effect for an organization, and where it comes from.
pub async fn effective_joining(org_uuid: &OrganizationId, conn: &DbConn) -> (Joining, JoiningSource) {
    if let Some(own) = OrgJoining::find(org_uuid, conn).await {
        let joining = Joining {
            auto_confirm: own.auto_confirm,
            invite_hours: own.invite_hours,
        };
        return (joining, JoiningSource::Own);
    }
    if let Some(client) = MspClient::find_by_org(org_uuid, conn).await {
        return (msp_default(&client.msp_uuid, conn).await, JoiningSource::Msp);
    }
    (Joining::server_default(), JoiningSource::Server)
}

/// How long an invitation to this organization lasts, in hours.
pub async fn invite_hours(org_uuid: &OrganizationId, conn: &DbConn) -> i64 {
    i64::from(effective_joining(org_uuid, conn).await.0.invite_hours)
}

/// Saving how people join while it fails partway, or while another request
/// saves it.
#[cfg(test)]
mod race_tests {
    use super::*;
    use crate::db::{
        DbPool,
        models::{Msp, Organization},
    };

    /// How long the other request takes to commit its save: far longer than
    /// a save takes, and far less than SQLite's busy timeout (5 seconds).
    const ANOTHER_SAVE: std::time::Duration = std::time::Duration::from_millis(300);

    fn joining(hours: i32) -> Joining {
        Joining {
            auto_confirm: false,
            invite_hours: hours,
        }
    }

    /// An organization's own setting and its MSP's default: a save that fails
    /// partway leaves the setting there was, so nobody joins meanwhile on the
    /// MSP's or the server's instead; before, the old setting was deleted
    /// first and the new one never written. And two saves at once go one
    /// after the other, the second saved over the first, instead of the
    /// second failing on the first's key.
    async fn a_save_never_leaves_it_without_its_setting(pool: DbPool) {
        let conn = pool.get().await.unwrap();
        let org = Organization::new("Acme Dental".to_owned(), "billing@example.test", None, None);
        org.save(&conn).await.unwrap();
        let msp = Msp::new("Northwind IT".to_owned());
        msp.insert(&conn).await.unwrap();
        OrgJoining::new(org.uuid.clone(), joining(24)).save(&conn).await.unwrap();
        MspJoining::new(msp.uuid.clone(), joining(24)).save(&conn).await.unwrap();

        conn.make_writes_fail("INSERT ON org_joining").await;
        assert!(OrgJoining::new(org.uuid.clone(), joining(48)).save(&conn).await.is_err());
        conn.writes_work_again("INSERT ON org_joining").await;
        assert_eq!(OrgJoining::find(&org.uuid, &conn).await.map(|j| j.invite_hours), Some(24));
        conn.make_writes_fail("INSERT ON msp_joining").await;
        assert!(MspJoining::new(msp.uuid.clone(), joining(48)).save(&conn).await.is_err());
        conn.writes_work_again("INSERT ON msp_joining").await;
        assert_eq!(MspJoining::find(&msp.uuid, &conn).await.map(|j| j.invite_hours), Some(24));

        let other = pool.another_request().await;
        OrgJoining::new(org.uuid.clone(), joining(48)).save(&other).await.unwrap();
        let committed = other.commit_after(ANOTHER_SAVE);
        let saved = OrgJoining::new(org.uuid.clone(), joining(72)).save(&conn).await;
        committed.await.unwrap();
        saved.map_err(|e| e.message().to_owned()).expect("the second save waits for the first, and is saved");
        assert_eq!(OrgJoining::find(&org.uuid, &conn).await.map(|j| j.invite_hours), Some(72));

        let other = pool.another_request().await;
        MspJoining::new(msp.uuid.clone(), joining(48)).save(&other).await.unwrap();
        let committed = other.commit_after(ANOTHER_SAVE);
        let saved = MspJoining::new(msp.uuid.clone(), joining(72)).save(&conn).await;
        committed.await.unwrap();
        saved.map_err(|e| e.message().to_owned()).expect("the second save waits for the first, and is saved");
        assert_eq!(MspJoining::find(&msp.uuid, &conn).await.map(|j| j.invite_hours), Some(72));
    }

    crate::on_each_database!(a_save_keeps_the_setting, 2, a_save_never_leaves_it_without_its_setting);
}
