-- Keykeeper: a removal is remembered after the account is deleted (DESIGN.md,
-- "Offboarding", in the meta repo). Deleting the account no longer takes the
-- organization's record of the removal with it, and the record keeps a hash
-- of the address, so someone who deletes their account and signs up again
-- with the same address is still someone the organization removed: a kept
-- invite link or install command only lets them ask to join. SQLite changes
-- a foreign key only by making the table again.
CREATE TABLE removed_members_kept (
    org_uuid   TEXT      NOT NULL REFERENCES organizations (uuid) ON DELETE CASCADE,
    user_uuid  TEXT      NOT NULL,
    removed_at TIMESTAMP NOT NULL,
    msp_uuid   TEXT      REFERENCES msps (uuid) ON DELETE SET NULL,
    revoked    BOOLEAN   NOT NULL,
    with_msp   BOOLEAN   NOT NULL DEFAULT 0,
    -- The SHA-256 of the address, lowercased, as it was at the removal.
    email_hash TEXT,
    PRIMARY KEY (org_uuid, user_uuid)
);
INSERT INTO removed_members_kept (org_uuid, user_uuid, removed_at, msp_uuid, revoked, with_msp)
    SELECT org_uuid, user_uuid, removed_at, msp_uuid, revoked, with_msp FROM removed_members;
DROP TABLE removed_members;
ALTER TABLE removed_members_kept RENAME TO removed_members;
CREATE INDEX keykeeper_removed_members_email ON removed_members (org_uuid, email_hash);
