-- Keykeeper: each plan reminder email, to each person it goes to (DESIGN.md,
-- "What happens when payment stops"), so it goes to each of them once and an
-- email that didn't go is tried again: one owner's failed delivery, or a run of
-- the job that stopped between choosing who to email and emailing them.
--   plan_uuid, notice, about: as in plan_notices (no foreign key, for the same
--     reason). The job removes the rows of plans that are gone.
--   user_uuid: whom it's for, one of whoever manages the plan when it's sent.
--   claimed_at: when a run of the job took it to send.
--   sent_at: when it went. Empty while a run is sending it, or after a run
--     that stopped: a claim half an hour old with nothing sent is taken again.
CREATE TABLE plan_reminder_sends (
    plan_uuid  TEXT      NOT NULL,
    notice     TEXT      NOT NULL,
    about      TIMESTAMP NOT NULL,
    user_uuid  TEXT      NOT NULL,
    claimed_at TIMESTAMP NOT NULL,
    sent_at    TIMESTAMP,
    PRIMARY KEY (plan_uuid, notice, about, user_uuid)
);
