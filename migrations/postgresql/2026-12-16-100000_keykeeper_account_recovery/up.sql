-- Keykeeper: getting back into a personal account, its first part (DESIGN.md,
-- "Getting back into a personal account", "What the server stores and
-- answers", in the meta repo). Everything here is by account and goes with
-- the account. Nothing here opens a vault on its own: the recovery code's
-- wrap is under a key made from the words on the person's sheet, which the
-- server never sees, and every token and code is kept only as its SHA-256.
-- Helpers and biometric keys come with the second part, in migrations of
-- their own; nothing here changes when they do.

-- The recovery code: the SHA-256 of its proof (the device sends the proof
-- when the code is used, and the server compares its hash in constant time),
-- the user key wrapped under the code's wrap key, as the device sent it, and
-- when it was made. One per account; a new code replaces it.
CREATE TABLE keykeeper_recovery_codes (
    user_uuid  TEXT     NOT NULL PRIMARY KEY REFERENCES users (uuid) ON DELETE CASCADE,
    proof_hash TEXT     NOT NULL,
    wrap       TEXT     NOT NULL,
    created_at TIMESTAMP NOT NULL
);

-- The account's waits, in whole hours from none to 90 days: the recovery
-- code's and a lost second step's, and the helper's, which is offered once
-- helpers ship and kept at its default until then. A wait that was lowered
-- stays as it was until the old wait has passed: the lowered value and when
-- it takes effect are kept beside it. No row: the defaults (3 days, 7 days,
-- 24 hours).
CREATE TABLE keykeeper_recovery_settings (
    user_uuid                 TEXT     NOT NULL PRIMARY KEY REFERENCES users (uuid) ON DELETE CASCADE,
    code_hours                INTEGER  NOT NULL,
    code_lowered_hours        INTEGER,
    code_lowered_from         TIMESTAMP,
    second_step_hours         INTEGER  NOT NULL,
    second_step_lowered_hours INTEGER,
    second_step_lowered_from  TIMESTAMP,
    helper_hours              INTEGER  NOT NULL,
    helper_lowered_hours      INTEGER,
    helper_lowered_from       TIMESTAMP
);

-- Each request to get back in, to delete the account by its emailed link, or
-- to turn Strict or its passkey tick off: its kind (code, second-step, helper,
-- pin-reset, delete, strict-off, passkey-only-off), whether an organization's
-- policy started it (then only the policy cancels it), its state (email,
-- second-step, waiting, released, done, canceled, expired), the device that
-- started it (none for a delete by link), so signing that device out cancels
-- it, with the SHA-256 of that device's refresh token then, so a reset from a
-- device that still unlocks is saved only if that session is still alive, and
-- where from; the SHA-256 of the device's token and of its emailed code; its
-- second step (none on the account, not-counted, authenticator, or security-
-- key) and how many were wrong (at most 5 a request); when its wait started
-- and ends, and the waits it took then; when it was approved, released,
-- canceled, or finished and by whom; the SHA-256 of its email's cancel link
-- token; and for a reset from a device that still unlocks the new master
-- password's values (as the server would save them: its own hash of the
-- device's hash, never the device's hash itself). Its state changes one at a
-- time, under the row's lock.
CREATE TABLE keykeeper_recovery_requests (
    uuid                   TEXT     NOT NULL PRIMARY KEY,
    user_uuid              TEXT     NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    kind                   TEXT     NOT NULL,
    state                  TEXT     NOT NULL,
    started_by_policy      BOOLEAN   NOT NULL DEFAULT FALSE,
    device_uuid            TEXT,
    device_type            INTEGER,
    device_name            TEXT,
    device_session_hash    TEXT,
    ip                     TEXT     NOT NULL,
    token_hash             TEXT,
    email_code_hash        TEXT,
    email_code_expires_at  TIMESTAMP,
    email_code_sends       INTEGER  NOT NULL DEFAULT 0,
    email_code_tries       INTEGER  NOT NULL DEFAULT 0,
    second_step            TEXT     NOT NULL,
    second_step_misses     INTEGER  NOT NULL DEFAULT 0,
    created_at             TIMESTAMP NOT NULL,
    started_at             TIMESTAMP,
    ends_at                TIMESTAMP,
    code_wait_hours        INTEGER,
    second_step_wait_hours INTEGER,
    helper_wait_hours      INTEGER,
    approved_at            TIMESTAMP,
    approved_by            TEXT,
    released_at            TIMESTAMP,
    canceled_at            TIMESTAMP,
    canceled_by            TEXT,
    finished_at            TIMESTAMP,
    cancel_token_hash      TEXT,
    new_password           TEXT
);
CREATE INDEX keykeeper_recovery_requests_device ON keykeeper_recovery_requests (user_uuid, device_uuid);
CREATE INDEX keykeeper_recovery_requests_cancel_token ON keykeeper_recovery_requests (cancel_token_hash);

-- A recovery session: the SHA-256 of its opaque token, the released request
-- it finishes, its challenge (32 random bytes, standard base64), which the
-- device signs when it finishes, and when both end (15 minutes after it was
-- given).
CREATE TABLE keykeeper_recovery_sessions (
    token_hash   TEXT     NOT NULL PRIMARY KEY,
    request_uuid TEXT     NOT NULL REFERENCES keykeeper_recovery_requests (uuid) ON DELETE CASCADE,
    challenge    TEXT     NOT NULL,
    expires_at   TIMESTAMP NOT NULL
);
CREATE INDEX keykeeper_recovery_sessions_request ON keykeeper_recovery_sessions (request_uuid);

-- A challenge for the user key's signing key, outside a recovery session:
-- registering the key, or a reset from a device that still unlocks. 32
-- random bytes (standard base64), for one account, the device that asked,
-- and one purpose (register, without-current), used once, good for 5
-- minutes.
CREATE TABLE keykeeper_recovery_challenges (
    challenge   TEXT     NOT NULL PRIMARY KEY,
    user_uuid   TEXT     NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    device_uuid TEXT     NOT NULL,
    purpose     TEXT     NOT NULL,
    expires_at  TIMESTAMP NOT NULL
);
CREATE INDEX keykeeper_recovery_challenges_user ON keykeeper_recovery_challenges (user_uuid);
CREATE INDEX keykeeper_recovery_challenges_expires ON keykeeper_recovery_challenges (expires_at);

-- Wrong second steps on the recovery grants, per account and day (UTC,
-- YYYY-MM-DD): at most 10 a day.
CREATE TABLE keykeeper_recovery_attempts (
    user_uuid          TEXT    NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    day                TEXT    NOT NULL,
    second_step_misses INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (user_uuid, day)
);

-- Each sign-in that got a session: when, the device, how (password, sso,
-- device, api-key, recovery), and the address. Kept 90 days. No place is
-- kept: it's worked out from the address when it's shown.
CREATE TABLE keykeeper_sign_in_history (
    uuid        TEXT     NOT NULL PRIMARY KEY,
    user_uuid   TEXT     NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    created_at  TIMESTAMP NOT NULL,
    device_uuid TEXT     NOT NULL,
    device_type INTEGER  NOT NULL,
    device_name TEXT     NOT NULL,
    how         TEXT     NOT NULL,
    ip          TEXT     NOT NULL
);
CREATE INDEX keykeeper_sign_in_history_user ON keykeeper_sign_in_history (user_uuid, created_at);
CREATE INDEX keykeeper_sign_in_history_created ON keykeeper_sign_in_history (created_at);

-- "This wasn't me": the SHA-256 of a link's token, good for 7 days, for one
-- sign-in only.
CREATE TABLE keykeeper_not_me_tokens (
    token_hash   TEXT     NOT NULL PRIMARY KEY,
    user_uuid    TEXT     NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    sign_in_uuid TEXT     NOT NULL REFERENCES keykeeper_sign_in_history (uuid) ON DELETE CASCADE,
    expires_at   TIMESTAMP NOT NULL
);
CREATE INDEX keykeeper_not_me_tokens_user ON keykeeper_not_me_tokens (user_uuid);

-- One row per account, beside upstream's users row so its saves don't change:
-- Strict (D54: no way back beyond the master password and the second step)
-- and its tick for only a passkey or security key, the user key's signing
-- public key (P-384, uncompressed, standard base64), whether the next
-- unlock must set a new master password, when the second step last worked,
-- and whether the server sent email when the account last used it. The
-- helper list's column comes with the helpers.
CREATE TABLE keykeeper_account_recovery (
    user_uuid             TEXT     NOT NULL PRIMARY KEY REFERENCES users (uuid) ON DELETE CASCADE,
    strict                BOOLEAN   NOT NULL DEFAULT FALSE,
    strict_passkey_only   BOOLEAN   NOT NULL DEFAULT FALSE,
    signing_key           TEXT,
    must_change_password  BOOLEAN   NOT NULL DEFAULT FALSE,
    second_step_worked_at TIMESTAMP,
    server_sent_email     BOOLEAN
);
