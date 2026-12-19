-- Keykeeper: only the days a plan was in effect are billed (DESIGN.md, "Plans
-- and billing", "Learning who has paid", in the meta repo).
--
-- Whether the plan that pays for the seats (an MSP's pool, or an
-- organization's own Business plan) was in effect when the day's reading was
-- taken: in a trial, paid, or in grace while a failed payment is retried. A
-- day it wasn't isn't billed. Readings from before this say it was, since
-- every day after a free period was billed then.
ALTER TABLE msp_client_seats ADD COLUMN in_effect BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE org_seats ADD COLUMN in_effect BOOLEAN NOT NULL DEFAULT TRUE;

-- How many of the month's days after its free ones weren't billed because
-- the plan had ended, which the invoice's line says. seat_days, prorated, and
-- amount_cents don't include them.
ALTER TABLE plan_invoices ADD COLUMN ended_days INTEGER NOT NULL DEFAULT 0;
