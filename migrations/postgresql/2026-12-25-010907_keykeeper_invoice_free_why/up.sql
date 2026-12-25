-- Keykeeper: why a month's first days weren't billed, which the invoice's line
-- says: the plan's reason for its free time when the month was worked out
-- (`trial`, `offer`, or `paid` for days the operator recorded as paid by hand
-- before billing by the day took over, DESIGN.md, "Learning who has paid", in
-- the meta repo). Empty for a month with none, and for months from before this.
ALTER TABLE plan_invoices ADD COLUMN free_why TEXT;
