-- Keykeeper: work and personal accounts (DESIGN.md, "Work and personal", in
-- the meta repo; the owner's D57).
--
-- Each member's own folder ("Each member's own folder", D57.2): a shared
-- folder of the organization with the membership it was made for and that
-- member's email when it was made. Upstream's apps see it as a "default user
-- collection" (type 1). One per membership. No reference to the membership:
-- the folder stays with the organization, under the email, when its member
-- leaves.
ALTER TABLE collections ADD COLUMN keykeeper_own_member TEXT;
ALTER TABLE collections ADD COLUMN keykeeper_own_email TEXT;
CREATE UNIQUE INDEX collections_keykeeper_own_member ON collections (keykeeper_own_member);

-- The work sites an organization's owners and admins list ("Work sites"):
-- domains, separated by spaces, that count as work for everyone in it. Only
-- the classifier on each member's device reads them.
CREATE TABLE keykeeper_work_sites (
    org_uuid TEXT NOT NULL PRIMARY KEY REFERENCES organizations (uuid) ON DELETE CASCADE,
    sites    TEXT NOT NULL
);

-- The logins an import sorted, each for its person, with when ("Fixing a sort
-- (7 days)"): only that person may move one out of Work, and only for 7 days.
CREATE TABLE keykeeper_sorted_items (
    cipher_uuid TEXT NOT NULL PRIMARY KEY REFERENCES ciphers (uuid) ON DELETE CASCADE,
    user_uuid   TEXT NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    sorted_at   TIMESTAMP NOT NULL
);
CREATE INDEX keykeeper_sorted_items_user ON keykeeper_sorted_items (user_uuid);
