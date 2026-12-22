-- Keykeeper: what the sign-in history keeps of each device besides its
-- sign-ins (DESIGN.md, "Sign-in history and 'This wasn't me'", in the meta
-- repo).

-- Each device's sessions, from the sign-in that started each: a sign-in's
-- (`refresh`), whose hash is the SHA-256 of the refresh token it gave the
-- device, and an API key's (`api-key`), whose hash is a random id kept while
-- the device keeps using the key. Each access token names its session's hash
-- (`keykeeper_session`), and is taken only while that session is the
-- device's: a device signed out has no rows, and once the account's sessions
-- end, none of its devices has. For a sign-in with another device's approval,
-- the device that approved it, so signing that one out signs this one out
-- too.
CREATE TABLE keykeeper_device_sessions (
    user_uuid    TEXT     NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    device_uuid  TEXT     NOT NULL,
    session_hash TEXT     NOT NULL,
    kind         TEXT     NOT NULL,
    approved_by  TEXT,
    started_at   TIMESTAMP NOT NULL,
    PRIMARY KEY (user_uuid, device_uuid, session_hash)
);

-- What a signed-in device showed in Settings since it signed in: the master
-- password, or a second step that counts, typed to change how the account
-- gets back in. It counts as a sign-in's would for the cancel email's check,
-- and goes with the device, or after 90 days.
CREATE TABLE keykeeper_device_proofs (
    user_uuid   TEXT     NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    device_uuid TEXT     NOT NULL,
    proved_at   TIMESTAMP NOT NULL,
    kind        TEXT     NOT NULL
);
CREATE INDEX keykeeper_device_proofs_device ON keykeeper_device_proofs (user_uuid, device_uuid, proved_at);
