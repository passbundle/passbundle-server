-- Keykeeper: "has to set up two-step login": someone a rule covers whom the
-- server left without a method that counts (an admin's reset, the rule
-- turned on or a role it covers, their own last method removed, a recovery
-- that ends with two-step login off, or a set-up answer to a device that
-- passed the new-device check). For 7 days, or until they finish a sign-in,
-- the new-device check takes a code by email from them at once (DESIGN.md,
-- "Has to set up two-step login").
CREATE TABLE two_step_setup_marks (
    user_uuid TEXT NOT NULL PRIMARY KEY REFERENCES users (uuid) ON DELETE CASCADE,
    cause     TEXT NOT NULL,
    set_at    TIMESTAMP NOT NULL
);
