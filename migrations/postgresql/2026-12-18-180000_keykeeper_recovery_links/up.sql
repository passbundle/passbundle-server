-- Keykeeper: getting back into a personal account, its first part's routes
-- (DESIGN.md, "Notices and Cancel" and "Two-step login at sign-up", in the
-- meta repo). Every token is kept only as its SHA-256, so an email sent
-- later can't carry the first one's link again, and each gets a link of its
-- own: the reminder a day before a wait's end (kept once it's sent, so it
-- goes once), and the notice that a request was released. Each cancels the
-- request as the first does, until the request ends.
ALTER TABLE keykeeper_recovery_requests ADD COLUMN reminder_token_hash TEXT;
ALTER TABLE keykeeper_recovery_requests ADD COLUMN released_token_hash TEXT;
CREATE INDEX keykeeper_recovery_requests_reminder_token ON keykeeper_recovery_requests (reminder_token_hash);
CREATE INDEX keykeeper_recovery_requests_released_token ON keykeeper_recovery_requests (released_token_hash);
CREATE INDEX keykeeper_recovery_requests_state ON keykeeper_recovery_requests (state, ends_at);

-- When the account's second step was last set up, for its check-up a week
-- later if nothing has used it since (second_step_worked_at).
ALTER TABLE keykeeper_account_recovery ADD COLUMN second_step_set_up_at TIMESTAMP;
