-- Keykeeper: when the job that ends waits to get back into an account last ran,
-- in one row (DESIGN.md, "Waits", in the meta repo). If the server was down for
-- hours, or a backup from then was restored, its next run moves every wait that
-- was going on by as long, so nobody's time to cancel passes while they can't.
CREATE TABLE keykeeper_recovery_job (
    id     INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
    ran_at TIMESTAMP NOT NULL
);

-- A reminder that's about to go, and when the mail service took it: a delete
-- by the emailed link is taken only a day after that, and one whose sending
-- may have failed goes again.
ALTER TABLE keykeeper_recovery_requests ADD COLUMN reminder_reserved_at TIMESTAMP;
ALTER TABLE keykeeper_recovery_requests ADD COLUMN reminder_sent_at TIMESTAMP;
