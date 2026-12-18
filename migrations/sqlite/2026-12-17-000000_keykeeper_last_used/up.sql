-- Keykeeper: when a login was last used (DESIGN.md, "When a login was last
-- used"). Each account's map of item ids to the day each was last used,
-- encrypted by its apps with the account's key: the server keeps only the
-- ciphertext, never learns which item was used, and forgets it when the
-- account's key changes.
CREATE TABLE keykeeper_last_used (
    user_uuid     TEXT NOT NULL PRIMARY KEY REFERENCES users (uuid) ON DELETE CASCADE,
    data          TEXT NOT NULL,
    revision_date TIMESTAMP NOT NULL
);

-- An organization's latest use of each item, and where its event log starts,
-- for its owners and admins: one grouped query each, never a walk through
-- the log 30 events at a time.
CREATE INDEX event_org_cipher_date ON event (org_uuid, cipher_uuid, event_date);
CREATE INDEX event_org_date ON event (org_uuid, event_date);
