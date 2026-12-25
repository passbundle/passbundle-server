-- Keykeeper: who said "No thanks" to the vault page's reminder that nothing
-- gets them back in if they forget their master password (DESIGN.md, "Nobody
-- signs up without a way back in, or being told").
CREATE TABLE way_back_reminders (
    user_uuid    TEXT NOT NULL PRIMARY KEY REFERENCES users (uuid) ON DELETE CASCADE,
    dismissed_at TIMESTAMP NOT NULL
);
