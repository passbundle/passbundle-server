-- Keykeeper: perks, perk codes, referral codes, and the price lock (DESIGN.md,
-- "Perks, referral codes and the price lock"). New tables only: there are no
-- accounts to bring along before launch.
--
-- perk_codes: what the owner hands out from the admin page. `code` is letters
-- and digits in capitals; `perk` is 'premium', 'families', or 'price_lock';
-- `uses` counts sign-ups that redeemed it, and a redemption counts one only
-- while it's on and `uses < use_limit`, in one statement, so two sign-ups
-- racing for the last use can't both have it.
CREATE TABLE perk_codes (
    uuid       TEXT      NOT NULL PRIMARY KEY,
    code       TEXT      NOT NULL UNIQUE,
    perk       TEXT      NOT NULL,
    use_limit  INTEGER   NOT NULL,
    uses       INTEGER   NOT NULL,
    enabled    BOOLEAN   NOT NULL,
    note       TEXT,
    created_at TIMESTAMP NOT NULL,
    updated_at TIMESTAMP NOT NULL,
    CHECK (use_limit >= 1 AND uses >= 0)
);

-- perks: what an account, an organization, or an MSP has. Exactly one of the
-- three holder columns is set, and at most one perk of each kind each.
--   covers_org: for a person's Families perk, the family it covers, set when
--     they make one; cleared if that family is deleted.
--   source: 'code', 'owner' (by hand), or 'first_year'; code_uuid and code
--     say which code, the text kept for the list if the code goes.
--   ends_at: null for life.
--   locked_*: a price lock's plan, the provider's price (or for a plan billed
--     by the day, its seat prices as the setting wrote them), the amount, its
--     currency and interval, and when it was locked; all null until the first
--     payment.
CREATE TABLE perks (
    uuid                TEXT      NOT NULL PRIMARY KEY,
    user_uuid           TEXT      REFERENCES users (uuid) ON DELETE CASCADE,
    org_uuid            TEXT      REFERENCES organizations (uuid) ON DELETE CASCADE,
    msp_uuid            TEXT      REFERENCES msps (uuid) ON DELETE CASCADE,
    covers_org          TEXT      UNIQUE REFERENCES organizations (uuid) ON DELETE SET NULL,
    perk                TEXT      NOT NULL,
    source              TEXT      NOT NULL,
    code_uuid           TEXT      REFERENCES perk_codes (uuid) ON DELETE SET NULL,
    code                TEXT,
    note                TEXT,
    granted_at          TIMESTAMP NOT NULL,
    ends_at             TIMESTAMP,
    locked_plan         TEXT,
    locked_price        TEXT,
    locked_amount_cents INTEGER,
    locked_currency     TEXT,
    locked_interval     TEXT,
    locked_at           TIMESTAMP,
    UNIQUE (user_uuid, perk),
    UNIQUE (org_uuid, perk),
    UNIQUE (msp_uuid, perk),
    CHECK (
        (user_uuid IS NOT NULL AND org_uuid IS NULL AND msp_uuid IS NULL)
        OR (user_uuid IS NULL AND org_uuid IS NOT NULL AND msp_uuid IS NULL)
        OR (user_uuid IS NULL AND org_uuid IS NULL AND msp_uuid IS NOT NULL)
    )
);

-- referral_codes: one for each account, organization, or MSP that has asked
-- for one. Eight characters that can't be misread.
CREATE TABLE referral_codes (
    code       TEXT      NOT NULL PRIMARY KEY,
    user_uuid  TEXT      UNIQUE REFERENCES users (uuid) ON DELETE CASCADE,
    org_uuid   TEXT      UNIQUE REFERENCES organizations (uuid) ON DELETE CASCADE,
    msp_uuid   TEXT      UNIQUE REFERENCES msps (uuid) ON DELETE CASCADE,
    created_at TIMESTAMP NOT NULL,
    CHECK (
        (user_uuid IS NOT NULL AND org_uuid IS NULL AND msp_uuid IS NULL)
        OR (user_uuid IS NULL AND org_uuid IS NOT NULL AND msp_uuid IS NULL)
        OR (user_uuid IS NULL AND org_uuid IS NULL AND msp_uuid IS NOT NULL)
    )
);

-- referrals: who referred whom, once, at sign-up: one row for each referred
-- account, never changed. The referrer is an account, an organization, or an
-- MSP. share_percent is the share in force when it was recorded, which it
-- keeps for as long as that customer pays.
CREATE TABLE referrals (
    user_uuid     TEXT      NOT NULL PRIMARY KEY REFERENCES users (uuid) ON DELETE CASCADE,
    ref_user      TEXT      REFERENCES users (uuid) ON DELETE CASCADE,
    ref_org       TEXT      REFERENCES organizations (uuid) ON DELETE CASCADE,
    ref_msp       TEXT      REFERENCES msps (uuid) ON DELETE CASCADE,
    code          TEXT      NOT NULL,
    share_percent INTEGER   NOT NULL,
    created_at    TIMESTAMP NOT NULL,
    CHECK (
        (ref_user IS NOT NULL AND ref_org IS NULL AND ref_msp IS NULL)
        OR (ref_user IS NULL AND ref_org IS NOT NULL AND ref_msp IS NULL)
        OR (ref_user IS NULL AND ref_org IS NULL AND ref_msp IS NOT NULL)
    )
);

-- referral_rates: each change of the share the owner made on the admin page.
-- The latest is the one new referrals get; with none, 20.
CREATE TABLE referral_rates (
    uuid          TEXT      NOT NULL PRIMARY KEY,
    share_percent INTEGER   NOT NULL,
    set_at        TIMESTAMP NOT NULL
);

-- plan_payments: each period a provider said was paid, for a plan paid a year
-- (or a month) at a time: one row for each subscription and period start, at
-- the subscription's price. The month's referral report reads these.
CREATE TABLE plan_payments (
    uuid         TEXT      NOT NULL PRIMARY KEY,
    user_uuid    TEXT      REFERENCES users (uuid) ON DELETE CASCADE,
    org_uuid     TEXT      REFERENCES organizations (uuid) ON DELETE CASCADE,
    msp_uuid     TEXT      REFERENCES msps (uuid) ON DELETE CASCADE,
    plan         TEXT      NOT NULL,
    provider     TEXT      NOT NULL,
    subscription TEXT      NOT NULL,
    period_start TIMESTAMP NOT NULL,
    amount_cents INTEGER   NOT NULL,
    currency     TEXT      NOT NULL,
    recorded_at  TIMESTAMP NOT NULL,
    UNIQUE (provider, subscription, period_start)
);
