-- Keykeeper: no master password hints (DESIGN.md, "No master password hint (D64)"):
-- any kept from before are cleared.
UPDATE users SET password_hint = NULL WHERE password_hint IS NOT NULL;
