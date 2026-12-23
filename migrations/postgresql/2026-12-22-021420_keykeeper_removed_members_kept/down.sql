DROP INDEX IF EXISTS keykeeper_removed_members_email;
ALTER TABLE removed_members DROP COLUMN email_hash;
DELETE FROM removed_members WHERE user_uuid NOT IN (SELECT uuid FROM users);
ALTER TABLE removed_members
    ADD CONSTRAINT removed_members_user_uuid_fkey FOREIGN KEY (user_uuid) REFERENCES users (uuid) ON DELETE CASCADE;
