-- Keykeeper: people nobody invited who tried to join an organization (the
-- install command's join or its emailed code), for its owners and admins to
-- invite in one click or dismiss (DESIGN.md, "Only people on the list join",
-- D61). One row per address per organization; a new try updates the time.
-- Inviting the address deletes its row.
CREATE TABLE keykeeper_join_asks (
    org_uuid TEXT NOT NULL REFERENCES organizations (uuid) ON DELETE CASCADE,
    email    TEXT NOT NULL,
    asked_at TIMESTAMP NOT NULL,
    PRIMARY KEY (org_uuid, email)
);
