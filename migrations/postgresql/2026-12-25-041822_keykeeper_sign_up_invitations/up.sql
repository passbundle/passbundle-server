-- Keykeeper: the organization's invitation an account was made from. Someone
-- who closed the tab before they had joined has an account that says nothing of
-- it, so their apps say the invitation still waits (keykeeper_joining,
-- waiting_to_join). Only for this one: anyone can invite any address, and name
-- the organization as they like, so an invitation nobody answered shows nothing
-- in anyone's vault. Written with the account, from the invitation's own signed
-- token. See DESIGN.md, "Joining".
CREATE TABLE sign_up_invitations (
    membership_uuid TEXT NOT NULL PRIMARY KEY REFERENCES users_organizations (uuid) ON DELETE CASCADE
);
