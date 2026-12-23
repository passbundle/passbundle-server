CREATE TABLE removed_members_before (
    org_uuid   TEXT      NOT NULL REFERENCES organizations (uuid) ON DELETE CASCADE,
    user_uuid  TEXT      NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    removed_at TIMESTAMP NOT NULL,
    msp_uuid   TEXT      REFERENCES msps (uuid) ON DELETE SET NULL,
    revoked    BOOLEAN   NOT NULL,
    with_msp   BOOLEAN   NOT NULL DEFAULT 0,
    PRIMARY KEY (org_uuid, user_uuid)
);
INSERT INTO removed_members_before (org_uuid, user_uuid, removed_at, msp_uuid, revoked, with_msp)
    SELECT org_uuid, user_uuid, removed_at, msp_uuid, revoked, with_msp FROM removed_members
    WHERE user_uuid IN (SELECT uuid FROM users);
DROP TABLE removed_members;
ALTER TABLE removed_members_before RENAME TO removed_members;
