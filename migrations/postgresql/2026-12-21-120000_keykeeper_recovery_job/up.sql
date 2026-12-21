-- Keykeeper: when the job that ends waits to get back into an account last ran,
-- in one row (DESIGN.md, "Waits", in the meta repo). If the server was down for
-- hours, or a backup from then was restored, its next run moves every wait that
-- was going on by as long, so nobody's time to cancel passes while they can't.
CREATE TABLE keykeeper_recovery_job (
    id     INTEGER NOT NULL PRIMARY KEY CHECK (id = 1),
    ran_at TIMESTAMP NOT NULL
);
