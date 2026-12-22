-- Keykeeper: when a family's owners were told that someone joined with its
-- link (DESIGN.md, "A family's invite link"). A join that stopped partway is
-- picked up again when its person tries again, and the owners are told then
-- if they weren't. Joins from before were told.
ALTER TABLE family_link_joins ADD COLUMN owners_told_at TIMESTAMP;
UPDATE family_link_joins SET owners_told_at = joined_at;
