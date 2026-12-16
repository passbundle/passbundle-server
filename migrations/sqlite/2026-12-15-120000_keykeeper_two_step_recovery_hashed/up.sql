-- Keykeeper: the two-step recovery code is kept only as a hash (DESIGN.md,
-- "Two-step login at sign-up", in the meta repo): `h1.` and the base64 of a
-- SHA-256, never the code. A code kept in the clear from before matches
-- nothing now, and a copy of the database could still be used to turn that
-- person's two-step login off, so it goes. Turning two-step login on again
-- makes a new code, and Settings, Two-step login makes one any time.
UPDATE users SET totp_recover = NULL WHERE totp_recover IS NOT NULL AND totp_recover NOT LIKE 'h1.%';
