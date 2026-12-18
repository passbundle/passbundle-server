-- Keykeeper: asking again before a passkey sign-in (DESIGN.md, "Passkeys",
-- "Asking again before a passkey sign-in (D38)", in the meta repo): 'everySite'
-- or 'chosenSites'. Without a row it's off, the default: an unlocked vault
-- counts as verified.
--
-- A person's own setting. Their chosen sites are encrypted with their account's
-- key (upstream's `2.<iv>|<data>|<mac>`), which the server can't read; empty
-- unless the mode is 'chosenSites'. Changed only with their master password.
CREATE TABLE user_passkey_ask_again (
    user_uuid TEXT NOT NULL PRIMARY KEY REFERENCES users (uuid) ON DELETE CASCADE,
    mode      TEXT NOT NULL,
    sites     TEXT NOT NULL
);

-- An organization's, for every confirmed member. Its chosen sites are a JSON
-- array of domains, which the server checks; '[]' unless the mode is
-- 'chosenSites'. Its owners, admins, and its MSP's admins change it.
CREATE TABLE org_passkey_ask_again (
    org_uuid TEXT NOT NULL PRIMARY KEY REFERENCES organizations (uuid) ON DELETE CASCADE,
    mode     TEXT NOT NULL,
    sites    TEXT NOT NULL
);
