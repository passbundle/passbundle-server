-- Keykeeper: an item's files are never lost or left half made (DESIGN.md,
-- "An item's files: never lost or left half made", in the meta repo).
--
-- When an upload of a v2 file took it to write, once its row had the file's
-- size: only one upload of a file writes it, and the daily job keeps a file
-- whose upload stopped after that only if it's whole. Empty until then.
ALTER TABLE attachment_uploads ADD COLUMN claimed_at TIMESTAMP;
