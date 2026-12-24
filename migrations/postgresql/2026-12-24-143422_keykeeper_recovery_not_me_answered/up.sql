-- Keykeeper: whether a signed-in device answered a finished recovery with
-- "This wasn't me" (POST /api/keykeeper/recovered/<id>/not-me). It acts once:
-- asked again, it answers as it did and does nothing more, so a session can't
-- send the email again and again or lock every web vault tab again and again
-- (DESIGN.md, "Settled in the web build"). Recoveries from before this say no.
ALTER TABLE keykeeper_recovery_requests ADD COLUMN not_me_answered BOOLEAN NOT NULL DEFAULT FALSE;
