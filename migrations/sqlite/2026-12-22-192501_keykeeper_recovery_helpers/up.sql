-- One entry per helping device. Invitations have only an email until acceptance.
ALTER TABLE keykeeper_account_recovery ADD COLUMN helper_list TEXT;
ALTER TABLE keykeeper_account_recovery ADD COLUMN helper_list_counter BIGINT NOT NULL DEFAULT 0;

CREATE TABLE keykeeper_helper_keys (
    helper_uuid TEXT NOT NULL REFERENCES users(uuid) ON DELETE CASCADE,
    device_uuid TEXT NOT NULL,
    public_key TEXT NOT NULL,
    created_at DATETIME NOT NULL,
    PRIMARY KEY (helper_uuid, device_uuid)
);

CREATE TABLE keykeeper_recovery_helpers (
    uuid TEXT NOT NULL PRIMARY KEY,
    person_uuid TEXT NOT NULL REFERENCES users(uuid) ON DELETE CASCADE,
    invited_email TEXT,
    helper_uuid TEXT REFERENCES users(uuid) ON DELETE CASCADE,
    device_uuid TEXT,
    kind TEXT NOT NULL,
    org_uuid TEXT REFERENCES organizations(uuid) ON DELETE CASCADE,
    status TEXT NOT NULL,
    helper_half_wrap TEXT,
    server_half_sealed TEXT,
    approval_key_sealed TEXT,
    key_wrap TEXT,
    pin TEXT,
    confirmed_key_sha256 TEXT,
    last_check_in DATETIME,
    needs_new_halves BOOLEAN NOT NULL DEFAULT FALSE,
    round INTEGER NOT NULL DEFAULT 0,
    commitment TEXT,
    comparison_key TEXT,
    helper_nonce TEXT,
    person_nonce TEXT,
    started_at DATETIME,
    ended BOOLEAN NOT NULL DEFAULT FALSE,
    FOREIGN KEY (helper_uuid, device_uuid) REFERENCES keykeeper_helper_keys(helper_uuid, device_uuid) ON DELETE CASCADE
);
CREATE UNIQUE INDEX named_devices ON keykeeper_recovery_helpers(person_uuid, helper_uuid, device_uuid) WHERE kind = 'named';
CREATE UNIQUE INDEX helper_invitations ON keykeeper_recovery_helpers(person_uuid, invited_email);
CREATE INDEX helping_devices ON keykeeper_recovery_helpers(helper_uuid, device_uuid);
CREATE INDEX invited_helpers ON keykeeper_recovery_helpers(invited_email);

-- One outstanding challenge per entry, consumed on use.
CREATE TABLE keykeeper_helper_challenges (
    entry_uuid TEXT NOT NULL PRIMARY KEY REFERENCES keykeeper_recovery_helpers(uuid) ON DELETE CASCADE,
    challenge TEXT NOT NULL,
    expires_at DATETIME NOT NULL
);

CREATE TABLE keykeeper_family_helper_choices (
    user_uuid TEXT NOT NULL REFERENCES users(uuid) ON DELETE CASCADE,
    org_uuid TEXT NOT NULL REFERENCES organizations(uuid) ON DELETE CASCADE,
    opted_out BOOLEAN NOT NULL,
    PRIMARY KEY (user_uuid, org_uuid)
);

-- Until the email code checks out, an unknown address has the same
-- pending step and reserves the same id. Then the parent owns the lock.
CREATE TABLE keykeeper_helper_requests (
    request_uuid TEXT NOT NULL PRIMARY KEY,
    parent_uuid TEXT UNIQUE REFERENCES keykeeper_recovery_requests(uuid) ON DELETE CASCADE,
    pending TEXT,
    expires_at DATETIME,
    public_key TEXT NOT NULL,
    round INTEGER NOT NULL,
    hand_off TEXT,
    CHECK (parent_uuid IS NULL OR parent_uuid = request_uuid)
);

-- Keep dropped handles across rounds even if an entry goes away.
CREATE TABLE keykeeper_helper_handles (
    request_uuid TEXT NOT NULL REFERENCES keykeeper_helper_requests(request_uuid) ON DELETE CASCADE,
    handle TEXT NOT NULL,
    helper_uuid TEXT NOT NULL,
    device_uuid TEXT NOT NULL,
    dropped BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (request_uuid, handle),
    UNIQUE (request_uuid, helper_uuid, device_uuid)
);

CREATE TABLE keykeeper_helper_rounds (
    request_uuid TEXT NOT NULL REFERENCES keykeeper_helper_requests(request_uuid) ON DELETE CASCADE,
    round INTEGER NOT NULL,
    commitment TEXT NOT NULL,
    asker_nonce TEXT,
    helper_nonce TEXT,
    entry_uuid TEXT,
    handle TEXT,
    opened_at DATETIME,
    ended BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (request_uuid, round),
    FOREIGN KEY (request_uuid, handle) REFERENCES keykeeper_helper_handles(request_uuid, handle) ON DELETE CASCADE
);
