-- Keykeeper: the second step a sign-in passed, where it's one that counts
-- (an authenticator app's code, or a security key or passkey), kept in the
-- sign-in history for the same 90 days (DESIGN.md, "Notices and Cancel", M2,
-- in the meta repo). The cancel email's "sign that device out" link refuses a
-- device that has shown the master password or such a second step since the
-- request it canceled started, and a sign-in with single sign-on or another
-- device's approval shows only the second.
ALTER TABLE keykeeper_sign_in_history ADD COLUMN second_step TEXT;
