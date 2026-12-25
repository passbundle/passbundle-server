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

-- Who made each item, when, and whether anyone else has changed its contents
-- since ("Fixing a sort (7 days)"). Written by the server as it saves a new
-- item, never from anything an app says, so only an item a person's own
-- import just made can be marked as sorted, and only one nobody else has
-- changed can be moved out of Work.
CREATE TABLE keykeeper_cipher_creators (
    cipher_uuid   TEXT NOT NULL PRIMARY KEY REFERENCES ciphers (uuid) ON DELETE CASCADE,
    created_by    TEXT NOT NULL,
    created_at    TIMESTAMP NOT NULL,
    others_edited BOOLEAN NOT NULL DEFAULT FALSE
);

-- The logins an import sorted, each for its person, with when its import made
-- it ("Fixing a sort (7 days)"): only that person may move one to their other
-- account, and only for 7 days. One mark per item, never replaced. When it
-- moved, if it has, so an app whose answer was lost can ask.
CREATE TABLE keykeeper_sorted_items (
    cipher_uuid TEXT NOT NULL PRIMARY KEY REFERENCES ciphers (uuid) ON DELETE CASCADE,
    user_uuid   TEXT NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    sorted_at   TIMESTAMP NOT NULL,
    moved_at    TIMESTAMP
);
CREATE INDEX keykeeper_sorted_items_user ON keykeeper_sorted_items (user_uuid);
