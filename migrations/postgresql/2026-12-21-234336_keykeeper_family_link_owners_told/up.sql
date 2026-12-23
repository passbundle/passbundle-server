-- Keykeeper: how a join with a family's link finished (DESIGN.md, "A
-- family's invite link").
--   collection_uuid: the shared folder the join gave Can edit in, written
--     with its place, from the link as it was then. Empty when the link named
--     none. No foreign key: it says what the join gave, even once the folder
--     is gone.
--   completed_at: when the join was done: accepted, and each of the family's
--     owners told. Trying again after that changes nothing, even once the
--     family has a new link or other folders. Joins from before are done.
ALTER TABLE family_link_joins ADD COLUMN collection_uuid TEXT;
ALTER TABLE family_link_joins ADD COLUMN completed_at TIMESTAMP;
UPDATE family_link_joins SET completed_at = joined_at;

-- Each email to one of a family's owners about a join with its link, so each
-- owner hears once, two tries at once don't both send it, and when the person
-- tries again only an owner whose email didn't go hears again.
--   claimed_at: when a try took it to send.
--   sent_at: when it went. Empty while a try is sending it, or after one that
--     stopped: a claim ten minutes old with nothing sent is taken again.
CREATE TABLE family_link_join_notices (
    membership_uuid TEXT      NOT NULL REFERENCES family_link_joins (membership_uuid) ON DELETE CASCADE,
    owner_uuid      TEXT      NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    claimed_at      TIMESTAMP NOT NULL,
    sent_at         TIMESTAMP,
    PRIMARY KEY (membership_uuid, owner_uuid)
);
