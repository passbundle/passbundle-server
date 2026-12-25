-- Keykeeper: for a plan billed by the day, as of the provider's last answer:
-- whether the bank account someone put on file is still waiting for them to
-- confirm two small deposits (bank_unconfirmed), and what the Plan page and
-- the plan's emails say about how it's being paid (payment_note: a month
-- made for them to pay because the method on file had a payment disputed,
-- or a payment disputed and not decided yet). Plans from before this have
-- neither.
ALTER TABLE plans ADD COLUMN bank_unconfirmed BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE plans ADD COLUMN payment_note TEXT;
