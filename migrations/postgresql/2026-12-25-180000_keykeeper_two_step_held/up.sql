-- Keykeeper: whether a two-step rule came to cover the account while it had no
-- method that counts. Its web vault sessions that proved who they are stay,
-- held back to setting one up (DESIGN.md, "Straight to set-up"); every other
-- session ended. Cleared when a method that counts is set up, or when no rule
-- covers the account any more. Accounts from before this say no.
ALTER TABLE keykeeper_account_recovery ADD COLUMN two_step_held BOOLEAN NOT NULL DEFAULT FALSE;
