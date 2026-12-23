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

-- Keykeeper: a page asked for an owner the provider has no customer for yet:
-- its idempotency key, kept until the customer and the page are written down,
-- so a first answer lost on the way back gets the same customer and page when
-- Pay is pressed again. `whose`: 'user:', 'organization:' or 'msp:' and the id.
CREATE TABLE billing_first_pages (
    provider   TEXT      NOT NULL,
    whose      TEXT      NOT NULL,
    plan       TEXT      NOT NULL,
    attempt    TEXT      NOT NULL,
    created_at TIMESTAMP NOT NULL,
    PRIMARY KEY (provider, whose)
);

-- Keykeeper: an account, an organization or an MSP being deleted, noted when
-- what the provider bills for it is canceled and before anything of it is
-- removed, so no page to pay opens for it meanwhile. No foreign key: it
-- outlives what it names. The billing job forgets one a day old.
CREATE TABLE billing_deletions (
    whose      TEXT      NOT NULL PRIMARY KEY,
    started_at TIMESTAMP NOT NULL
);

-- Keykeeper: an organization whose owner opened a page to pay for Families
-- (`attempt`, the page's idempotency key): its people are held to a family's
-- limit from then, as if it were paid, for as long as that payment is
-- unresolved: until it's paid, or the provider says the page expired or was
-- closed without a payment. So it can't pay for six with seven.
CREATE TABLE families_reservations (
    org_uuid    TEXT      NOT NULL PRIMARY KEY REFERENCES organizations (uuid) ON DELETE CASCADE,
    attempt     TEXT      NOT NULL,
    reserved_at TIMESTAMP NOT NULL
);
