-- Keykeeper: a refresh finds its sign-in session by the SHA-256 of its
-- refresh token, of the several a device may have (a second tab of the web
-- vault signs in beside the first). DESIGN.md, "Sign-in history and 'This
-- wasn't me'", in the meta repo.
CREATE INDEX keykeeper_device_sessions_hash ON keykeeper_device_sessions (session_hash);
