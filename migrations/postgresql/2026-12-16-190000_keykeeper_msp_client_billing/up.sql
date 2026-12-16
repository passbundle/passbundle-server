-- Keykeeper: who pays for an MSP's client (DESIGN.md, "MSP console", "Who
-- pays for a client", in the meta repo). Used only where plans are enforced.
--
-- FALSE, the default, is "Billed to our pool": the MSP's pool covers the
-- client, however it became one (made in the console, joined with a code, or
-- moved from another MSP). TRUE is "The client pays directly": its own plan
-- applies. Only the MSP's admins set it, in the MSP's console. The setting
-- goes with the client's row, so a client that leaves or moves starts over.
ALTER TABLE msp_clients ADD COLUMN client_pays BOOLEAN NOT NULL DEFAULT FALSE;
