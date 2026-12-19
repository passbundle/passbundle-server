-- Keykeeper: each account's and organization's hybrid key pair (DESIGN.md,
-- "Quantum-safe encryption", "Keys", in the meta repo): the public key
-- (standard base64 of 1,668 bytes: format 1, MLKEM1024-P384, its key) that
-- keys shared with them are wrapped to, and its private form, a type 2 string
-- under the account's user key or the organization's key, which the server
-- can't open. Nothing moves over: there are no accounts yet, and the test
-- server's data is reset with this release.
ALTER TABLE users ADD COLUMN keykeeper_kem_public_key TEXT;
ALTER TABLE users ADD COLUMN keykeeper_kem_private_key TEXT;
ALTER TABLE organizations ADD COLUMN keykeeper_kem_public_key TEXT;
ALTER TABLE organizations ADD COLUMN keykeeper_kem_private_key TEXT;
