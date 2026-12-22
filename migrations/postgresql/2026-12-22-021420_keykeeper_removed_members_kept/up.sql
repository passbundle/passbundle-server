-- Keykeeper: a removal is remembered after the account is deleted (DESIGN.md,
-- "Offboarding", in the meta repo). Deleting the account no longer takes the
-- organization's record of the removal with it, and the record keeps a hash
-- of the address, so someone who deletes their account and signs up again
-- with the same address is still someone the organization removed: a kept
-- invite link or install command only lets them ask to join.
ALTER TABLE removed_members DROP CONSTRAINT IF EXISTS removed_members_user_uuid_fkey;
-- The SHA-256 of the address, lowercased, as it was at the removal.
ALTER TABLE removed_members ADD COLUMN email_hash TEXT;
CREATE INDEX keykeeper_removed_members_email ON removed_members (org_uuid, email_hash);
