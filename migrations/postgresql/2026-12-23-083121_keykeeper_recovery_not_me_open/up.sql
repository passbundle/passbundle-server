-- Keykeeper: whether a signed-in device may still answer a finished recovery
-- with "This wasn't me" (POST /api/keykeeper/recovered/<id>/not-me). True
-- once the recovery has finished, after its own end of the account's
-- sessions; false again once the account's sessions end after it (a new
-- master password, a key change, another recovery, "Deauthorize sessions"):
-- every device was signed out then, that recovery's too (DESIGN.md,
-- "Sign-in history and 'This wasn't me'"). Recoveries from before this say no.
ALTER TABLE keykeeper_recovery_requests ADD COLUMN not_me_open BOOLEAN NOT NULL DEFAULT FALSE;
