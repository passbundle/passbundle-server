-- Keykeeper: the page to pay that's open for each of the provider's customers
-- (DESIGN.md, "Learning who has paid", "One page to pay at a time"): one row
-- each, so a second click, a second tab, or a second owner gets the same page,
-- never a second subscription. It's written before the provider is asked
-- (`attempt` is the request's idempotency key), completed with the page, and
-- removed once the provider says it's paid or the page has expired.
-- `payer_gone_at`: whoever it was for was deleted. The row stays, with no tie to
-- them, until nothing on the page can still be paid, so a payment made there
-- late is canceled, not kept.
-- `looked_at`: when the billing job last asked the provider about it, which it
-- does once the page is ten minutes old and then once an hour.
CREATE TABLE billing_checkouts (
    provider      TEXT      NOT NULL,
    customer      TEXT      NOT NULL,
    plan          TEXT      NOT NULL,
    attempt       TEXT      NOT NULL,
    session       TEXT,
    url           TEXT,
    created_at    TIMESTAMP NOT NULL,
    expires_at    TIMESTAMP NOT NULL,
    payer_gone_at TIMESTAMP,
    looked_at     TIMESTAMP,
    PRIMARY KEY (provider, customer)
);
