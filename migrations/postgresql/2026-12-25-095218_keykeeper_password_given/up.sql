-- Keykeeper: whether the account's master password is one an organization's
-- account recovery set, which the person was given and somebody else knows.
-- Until they've chosen their own, the server holds their vault back (DESIGN.md,
-- "Someone recovered chooses their own"). Accounts from before this say no.
ALTER TABLE keykeeper_account_recovery ADD COLUMN password_given BOOLEAN NOT NULL DEFAULT FALSE;
