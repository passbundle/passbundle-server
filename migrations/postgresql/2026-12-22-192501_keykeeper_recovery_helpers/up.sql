-- One entry per helping device. Invitations have only an email until acceptance.
ALTER TABLE keykeeper_account_recovery ADD COLUMN helper_list TEXT;
ALTER TABLE keykeeper_account_recovery ADD COLUMN helper_list_counter BIGINT NOT NULL DEFAULT 0;

CREATE TABLE keykeeper_helper_keys (
    helper_uuid VARCHAR(40) NOT NULL REFERENCES users(uuid) ON DELETE CASCADE,
    device_uuid VARCHAR(40) NOT NULL,
    public_key TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL,
    PRIMARY KEY (helper_uuid, device_uuid)
);

CREATE TABLE keykeeper_recovery_helpers (
    uuid VARCHAR(40) NOT NULL PRIMARY KEY,
    person_uuid VARCHAR(40) NOT NULL REFERENCES users(uuid) ON DELETE CASCADE,
    invited_email TEXT,
    helper_uuid VARCHAR(40) REFERENCES users(uuid) ON DELETE CASCADE,
    device_uuid VARCHAR(40),
    kind TEXT NOT NULL,
    org_uuid VARCHAR(40) REFERENCES organizations(uuid) ON DELETE CASCADE,
    status TEXT NOT NULL,
    helper_half_wrap TEXT,
    server_half_sealed TEXT,
    approval_key_sealed TEXT,
    key_wrap TEXT,
    pin TEXT,
    confirmed_key_sha256 TEXT,
    last_check_in TIMESTAMP,
    needs_new_halves BOOLEAN NOT NULL DEFAULT FALSE,
    round INTEGER NOT NULL DEFAULT 0,
    commitment TEXT,
    comparison_key TEXT,
    helper_nonce TEXT,
    person_nonce TEXT,
    started_at TIMESTAMP,
    ended BOOLEAN NOT NULL DEFAULT FALSE,
    FOREIGN KEY (helper_uuid, device_uuid) REFERENCES keykeeper_helper_keys(helper_uuid, device_uuid) ON DELETE CASCADE
);
CREATE UNIQUE INDEX named_devices ON keykeeper_recovery_helpers(person_uuid, helper_uuid, device_uuid) WHERE kind = 'named';
CREATE UNIQUE INDEX helper_invitations ON keykeeper_recovery_helpers(person_uuid, invited_email);
CREATE INDEX helping_devices ON keykeeper_recovery_helpers(helper_uuid, device_uuid);
CREATE INDEX invited_helpers ON keykeeper_recovery_helpers(invited_email);

-- One outstanding challenge per entry, consumed on use.
CREATE TABLE keykeeper_helper_challenges (
    entry_uuid VARCHAR(40) NOT NULL PRIMARY KEY REFERENCES keykeeper_recovery_helpers(uuid) ON DELETE CASCADE,
    challenge TEXT NOT NULL,
    expires_at TIMESTAMP NOT NULL
);

CREATE TABLE keykeeper_family_helper_choices (
    user_uuid VARCHAR(40) NOT NULL REFERENCES users(uuid) ON DELETE CASCADE,
    org_uuid VARCHAR(40) NOT NULL REFERENCES organizations(uuid) ON DELETE CASCADE,
    opted_out BOOLEAN NOT NULL,
    PRIMARY KEY (user_uuid, org_uuid)
);

-- Until the email code checks out, an unknown address has the same
-- pending step and reserves the same id. Then the parent owns the lock.
CREATE TABLE keykeeper_helper_requests (
    request_uuid VARCHAR(40) NOT NULL PRIMARY KEY,
    parent_uuid VARCHAR(40) UNIQUE REFERENCES keykeeper_recovery_requests(uuid) ON DELETE CASCADE,
    pending TEXT,
    expires_at TIMESTAMP,
    public_key TEXT NOT NULL,
    round INTEGER NOT NULL,
    hand_off TEXT,
    CHECK (parent_uuid IS NULL OR parent_uuid = request_uuid)
);

-- Keep dropped handles across rounds even if an entry goes away.
CREATE TABLE keykeeper_helper_handles (
    request_uuid VARCHAR(40) NOT NULL REFERENCES keykeeper_helper_requests(request_uuid) ON DELETE CASCADE,
    handle TEXT NOT NULL,
    helper_uuid VARCHAR(40) NOT NULL,
    device_uuid VARCHAR(40) NOT NULL,
    dropped BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (request_uuid, handle),
    UNIQUE (request_uuid, helper_uuid, device_uuid)
);

CREATE TABLE keykeeper_helper_rounds (
    request_uuid VARCHAR(40) NOT NULL REFERENCES keykeeper_helper_requests(request_uuid) ON DELETE CASCADE,
    round INTEGER NOT NULL,
    commitment TEXT NOT NULL,
    asker_nonce TEXT,
    helper_nonce TEXT,
    entry_uuid VARCHAR(40),
    handle TEXT,
    opened_at TIMESTAMP,
    ended BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (request_uuid, round),
    FOREIGN KEY (request_uuid, handle) REFERENCES keykeeper_helper_handles(request_uuid, handle) ON DELETE CASCADE
);
