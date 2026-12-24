// Keykeeper: a company's own organization, set up without an MSP. "New
// organization" can start one with the Business preset, which an MSP's client
// gets from the MSP's default policies: account recovery, single
// organization, master password requirements, and the Everyone and Admins
// collections, plus an install command for rolling it out. All in one call, so
// a closed browser tab can't leave it half set up. See DESIGN.md, "A company's
// own IT".
//
// Or as a family: upstream's organization, with no policies and one
// collection, which the server remembers was made as a family, so it has the
// family invite link on any server (DESIGN.md, "A family's invite link").

use rocket::{Route, serde::json::Json};

use super::{keykeeper_msp, keykeeper_msp_policies};
use crate::{
    CONFIG,
    api::{ApiResult, JsonResult},
    auth::Headers,
    db::{
        DbConn,
        models::{
            Collection, FAMILY_PRESET, Membership, MembershipStatus, MembershipType, OrgPolicy, OrgPolicyType,
            OrgSetup, Organization, OrganizationId, User,
        },
    },
    keykeeper_hybrid,
};

pub fn routes() -> Vec<Route> {
    routes![create_organization]
}

const BUSINESS_PRESET: &str = "business";

/// An organization made without its hybrid key pair, as upstream's apps and
/// earlier builds of ours make them.
pub(super) const NO_ORGANIZATION_PAIR: &str = "Update the app to make an organization on this server.";

/// What every way to make an organization takes besides upstream's (DESIGN.md,
/// "Quantum-safe encryption", "Formats"): its id, which its owner's app makes,
/// since the owner's wrap of the organization's key names the id before the
/// organization exists; its hybrid key pair; and that wrap itself, quantum-safe
/// and to the owner's current hybrid key. All checked before anything is
/// written, and the id taken only if no organization has it
/// (`Organization::insert_new`). Which id the wrap names is in HPKE's
/// associated data, which only the owner's app can check, when it opens it.
pub(super) struct NewOrganization {
    id: OrganizationId,
    kem_public_key: String,
    kem_private_key: String,
}

impl NewOrganization {
    /// The id, the pair, and the owner's wrap of the organization's key, as an
    /// app sends them, checked.
    pub(super) fn checked(
        id: Option<&str>,
        kem_public_key: Option<&str>,
        kem_private_key: Option<&str>,
        owner_key: &str,
        owner: &User,
    ) -> ApiResult<Self> {
        let Some(id) = id else {
            err!(keykeeper_hybrid::NOT_AN_ORGANIZATION_ID)
        };
        if let Err(why) = keykeeper_hybrid::organization_id(id) {
            err!(why)
        }
        let (kem_public_key, kem_private_key) = match keykeeper_hybrid::pair(kem_public_key, kem_private_key) {
            Ok(Some(pair)) => pair,
            Ok(None) => err!(NO_ORGANIZATION_PAIR),
            Err(why) => err!(why),
        };
        let recipient = owner.keykeeper_kem_public_key.as_deref().unwrap_or_default();
        if let Err(why) = keykeeper_hybrid::wrap(owner_key, keykeeper_hybrid::Purpose::OrganizationKey, recipient) {
            err!(why)
        }
        Ok(Self {
            id: OrganizationId::from(id.to_owned()),
            kem_public_key,
            kem_private_key,
        })
    }

    /// The organization these make: upstream's, with this id and hybrid key
    /// pair.
    pub(super) fn organization(
        self,
        name: String,
        billing_email: &str,
        private_key: Option<String>,
        public_key: Option<String>,
    ) -> Organization {
        let mut org = Organization::new(name, billing_email, private_key, public_key);
        org.uuid = self.id;
        org.keykeeper_kem_public_key = Some(self.kem_public_key);
        org.keykeeper_kem_private_key = Some(self.kem_private_key);
        org
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct OrgKeys {
    encrypted_private_key: String,
    public_key: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct CreateOrgData {
    name: String,
    billing_email: Option<String>,
    /// The default collection's name, encrypted with the new org key. With the
    /// Business preset, this is the "Everyone" collection.
    collection_name: String,
    /// With the Business preset: the "Admins" collection's name, encrypted with
    /// the new org key.
    admins_collection_name: Option<String>,
    /// "business" for the Business preset, "family" for a family (or a
    /// group), or none.
    preset: Option<String>,
    /// The new org key, wrapped for the caller (keykeeper_hybrid).
    key: String,
    keys: OrgKeys,
    /// The new organization's id and its hybrid key pair (`NewOrganization`).
    keykeeper_id: Option<String>,
    keykeeper_kem_public_key: Option<String>,
    keykeeper_kem_private_key: Option<String>,
}

/// Creates an organization owned by the caller, as upstream's does, with the
/// Business preset when asked for, or remembered as a family.
#[post("/keykeeper/organizations", data = "<data>")]
async fn create_organization(headers: Headers, data: Json<CreateOrgData>, conn: DbConn) -> JsonResult {
    // Upstream's own checks for creating an organization.
    if !CONFIG.is_org_creation_allowed(&headers.user.email) {
        err!("User not allowed to create organizations")
    }
    if OrgPolicy::is_applicable_to_user(&headers.user.uuid, OrgPolicyType::SingleOrg, None, &conn).await {
        err!(
            "You may not create an organization. You belong to an organization which has a policy that prohibits you from being a member of any other organization."
        )
    }

    let data = data.into_inner();
    let name = keykeeper_msp::clean_name(&data.name)?;
    let (business, family) = match data.preset.as_deref() {
        None | Some("none") => (false, false),
        Some(BUSINESS_PRESET) => (true, false),
        Some(FAMILY_PRESET) => (false, true),
        Some(_) => err!("Preset must be business, family, or none"),
    };
    let admins_collection = match (business, data.admins_collection_name) {
        (true, Some(admins)) => Some(admins),
        (true, None) => err!("The Business preset needs the Admins collection's name"),
        (false, _) => None,
    };
    let billing_email = data.billing_email.filter(|e| !e.trim().is_empty()).unwrap_or(headers.user.email.clone());
    let new = NewOrganization::checked(
        data.keykeeper_id.as_deref(),
        data.keykeeper_kem_public_key.as_deref(),
        data.keykeeper_kem_private_key.as_deref(),
        &data.key,
        &headers.user,
    )?;

    let org = new.organization(name, &billing_email, Some(data.keys.encrypted_private_key), Some(data.keys.public_key));
    let mut owner = Membership::new(headers.user.uuid.clone(), org.uuid.clone(), None);
    owner.akey = data.key;
    owner.access_all = true;
    owner.atype = MembershipType::Owner as i32;
    owner.status = MembershipStatus::Confirmed as i32;
    let collection = Collection::new(org.uuid.clone(), data.collection_name, None);

    // Keykeeper: only if no organization has its id.
    org.insert_new(&conn).await?;
    owner.save(&conn).await?;
    collection.save(&conn).await?;
    // Keykeeper: its trial starts now, where plans are enforced (DESIGN.md,
    // "The trial clock"). A family's is on Families: six people and no
    // company features from its first day ("Made as a family").
    crate::db::models::start_trial_now(&crate::db::models::PlanOwner::Organization(org.uuid.clone()), &conn).await?;
    if family {
        crate::db::models::families_from_the_first_day(&org.uuid, &conn).await?;
    }
    if business {
        if let Some(admins) = admins_collection {
            Collection::new(org.uuid.clone(), admins, None).save(&conn).await?;
        }
        keykeeper_msp_policies::apply_business_preset(&org.uuid, &headers, &conn).await?;
        OrgSetup::new(org.uuid.clone(), Some(BUSINESS_PRESET.to_owned()), Some(collection.uuid.clone()), true)?
            .insert(&conn)
            .await?;
    }
    if family {
        // Remembered, with no install command and no collection for people
        // who join: the family invite link names its own.
        OrgSetup::new(org.uuid.clone(), Some(FAMILY_PRESET.to_owned()), None, false)?.insert(&conn).await?;
        // Keykeeper: a Families perk of theirs that covers no family yet
        // covers this one (DESIGN.md, "Perks, referral codes and the price
        // lock").
        if crate::db::models::family_made(&headers.user.uuid, &org.uuid, &conn).await {
            info!("A Families perk covers a family just made.");
        }
    }
    Ok(Json(org.to_json()))
}

#[cfg(test)]
mod tests {
    use rocket::serde::json::Json;
    use serde_json::{Value, json};

    use super::*;
    use crate::{
        auth::ClientIp,
        db::{
            DbPool,
            models::{Device, DeviceId, ORGANIZATION_ID_TAKEN},
        },
        keykeeper_hybrid::stand_in,
    };

    const ACME: &str = "0a3d6f9c-2e5b-4a8d-b1c4-7f0a3d6e9b27";

    async fn person(name: &str, conn: &DbConn) -> User {
        let mut user = User::new(&format!("{name}@example.test"), None);
        user.keykeeper_kem_public_key = Some(stand_in::public_key(name));
        user.create(conn).await.unwrap();
        user
    }

    async fn headers(user: &User, conn: &DbConn) -> Headers {
        Headers {
            host: "https://127.0.0.1".to_owned(),
            device: Device::new(DeviceId::from(format!("d-{}", user.uuid)), user.uuid.clone(), "test".to_owned(), 9),
            user: User::find_by_uuid(&user.uuid, conn).await.unwrap(),
            ip: ClientIp {
                ip: "127.0.0.1".parse().unwrap(),
            },
        }
    }

    /// What the web vault sends to make an organization owned by `owner`,
    /// with `more` over it.
    fn creation(name: &str, owner: &User, more: &Value) -> Json<CreateOrgData> {
        let mut data = json!({
            "name": name,
            "billingEmail": null,
            "collectionName": "2.everyone",
            "key": owner.keykeeper_kem_public_key.as_deref().map(stand_in::wrap).unwrap_or_default(),
            "keys": {"encryptedPrivateKey": "2.org-private-key", "publicKey": "org-public-key"},
            "keykeeperId": ACME,
            "keykeeperKemPublicKey": stand_in::public_key("acme"),
            "keykeeperKemPrivateKey": stand_in::private_form("acme"),
        });
        for (field, value) in more.as_object().unwrap() {
            if value.is_null() {
                data.as_object_mut().unwrap().remove(field);
            } else {
                data[field] = value.clone();
            }
        }
        Json(serde_json::from_value(data).unwrap())
    }

    async fn make(name: &str, owner: &User, more: &Value, pool: &DbPool) -> Result<Value, String> {
        let conn = pool.get().await.unwrap();
        let headers = headers(owner, &conn).await;
        create_organization(headers, creation(name, owner, more), conn)
            .await
            .map(Json::into_inner)
            .map_err(|e| e.message().to_owned())
    }

    /// Every refusal comes before anything is written; the creation that
    /// passes stores exactly the id its owner's app made, with the hybrid key
    /// pair, and the owner's wrap as their key.
    #[rocket::async_test]
    async fn a_new_organization_takes_the_id_its_owners_app_made() {
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let ana = person("ana", &conn).await;
        let other = stand_in::public_key("someone-else");
        let refusals = [
            (json!({"keykeeperId": null}), keykeeper_hybrid::NOT_AN_ORGANIZATION_ID),
            (json!({"keykeeperId": "not-an-id"}), keykeeper_hybrid::NOT_AN_ORGANIZATION_ID),
            (json!({"keykeeperId": ACME.to_uppercase()}), keykeeper_hybrid::NOT_AN_ORGANIZATION_ID),
            (json!({"keykeeperId": "0a3d6f9c-2e5b-1a8d-b1c4-7f0a3d6e9b27"}), keykeeper_hybrid::NOT_AN_ORGANIZATION_ID),
            (json!({"keykeeperKemPublicKey": null, "keykeeperKemPrivateKey": null}), NO_ORGANIZATION_PAIR),
            (json!({"keykeeperKemPublicKey": "AAAA"}), keykeeper_hybrid::NOT_A_PUBLIC_KEY),
            (json!({"keykeeperKemPrivateKey": null}), keykeeper_hybrid::NOT_A_PRIVATE_KEY),
            (json!({"keykeeperKemPrivateKey": "2.AAAA|AAAA|AAAA"}), keykeeper_hybrid::NOT_A_PRIVATE_KEY),
            (json!({"key": "4.AAAA"}), keykeeper_hybrid::RSA_WRAP),
            (json!({"key": "2.AAAA|AAAA|AAAA"}), keykeeper_hybrid::NOT_A_WRAP),
            (json!({"key": stand_in::wrap(&other)}), keykeeper_hybrid::OTHER_RECIPIENT),
        ];
        for (more, why) in refusals {
            assert_eq!(make("Acme", &ana, &more, &pool).await, Err(why.to_owned()), "{more}");
        }
        assert!(Organization::get_all(&conn).await.is_empty(), "nothing was written");

        let made = make("Acme", &ana, &json!({}), &pool).await.unwrap();
        assert_eq!(made["id"], ACME);
        let org = Organization::find_by_uuid(&ACME.to_owned().into(), &conn).await.unwrap();
        assert_eq!(
            (org.keykeeper_kem_public_key, org.keykeeper_kem_private_key),
            (Some(stand_in::public_key("acme")), Some(stand_in::private_form("acme")))
        );
        let owner = Membership::find_by_user_and_org(&ana.uuid, &org.uuid, &conn).await.unwrap();
        assert_eq!(owner.akey, stand_in::wrap(ana.keykeeper_kem_public_key.as_deref().unwrap()));
        assert_eq!(owner.status, MembershipStatus::Confirmed as i32);
    }

    /// An id another organization has is refused, and the other one stays
    /// as it was; an owner with no hybrid key makes none.
    #[rocket::async_test]
    async fn an_id_in_use_is_refused() {
        let pool = DbPool::for_test_pool_of(2);
        let conn = pool.get().await.unwrap();
        let ana = person("ana", &conn).await;
        let bo = person("bo", &conn).await;
        make("Acme", &ana, &json!({}), &pool).await.unwrap();
        assert_eq!(make("Fabrikam", &bo, &json!({}), &pool).await, Err(ORGANIZATION_ID_TAKEN.to_owned()));
        let org = Organization::find_by_uuid(&ACME.to_owned().into(), &conn).await.unwrap();
        assert_eq!(org.name, "Acme");
        assert!(Membership::find_by_user_and_org(&bo.uuid, &org.uuid, &conn).await.is_none());
        assert_eq!(Organization::get_all(&conn).await.len(), 1);

        let mut cy = User::new("cy@example.test", None);
        cy.create(&conn).await.unwrap();
        let fresh = json!({"keykeeperId": "1b4e7a0d-3f6c-4b9e-a2d5-8c1f4a7e0d39", "key": stand_in::wrap(&stand_in::public_key("cy"))});
        assert_eq!(make("Cy", &cy, &fresh, &pool).await, Err(keykeeper_hybrid::OTHER_RECIPIENT.to_owned()));
    }
}
