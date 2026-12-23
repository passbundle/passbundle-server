-- Keykeeper: when the account's sessions last ended (a new master password, a
-- legacy contact's takeover, "Deauthorize sessions", or anything else that
-- gives it a new security stamp), kept only once a device had finished a
-- sign-in. A device not used since can't approve a new device's sign-in: its
-- session is over (DESIGN.md, "New-device check"). And an account with this
-- row has signed in before, so its next sign-in isn't counted as its first.
CREATE TABLE sessions_ended (
    user_uuid TEXT      NOT NULL PRIMARY KEY REFERENCES users (uuid) ON DELETE CASCADE,
    ended_at  TIMESTAMP NOT NULL
);
