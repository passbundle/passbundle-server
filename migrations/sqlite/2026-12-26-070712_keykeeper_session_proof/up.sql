-- Keykeeper: what the person showed to start a session: "password" (the master
-- password, typed there) or "single-sign-on". Written by the server as it takes
-- the sign-in, with the session. A two-step rule that comes to cover someone
-- holds back the web vault sessions that say so and ends the others
-- (DESIGN.md, "Straight to set-up"). Nothing for a session with a device's
-- approval alone, for an API key's, and for every one from before this.
ALTER TABLE keykeeper_device_sessions ADD COLUMN proof TEXT;
