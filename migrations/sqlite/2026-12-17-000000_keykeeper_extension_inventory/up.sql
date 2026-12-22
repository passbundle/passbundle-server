-- Keykeeper: the browser extensions on the computers of an organization's
-- people (DESIGN.md, "Browser extension management"). A member's desktop app
-- reads each browser profile's extensions (never history, browsing data, or
-- an extension's storage) and sends them for the computer: one row per
-- account and device, replaced by a newer read. Kept only while an
-- organization the person has joined sees them, and only the fields the
-- server checked (`report`, JSON).
--
-- `revision` is the app's own count of its reads on this computer: a report
-- replaces only an older one. `audience` is the organizations that saw it
-- when it came (JSON, sorted ids): one is shown only while the same ones see
-- this person, so an organization never sees what was read for others.
-- `complete` says the read was whole; `complete_at` is when the last whole
-- one came, as an incomplete read keeps it.
CREATE TABLE keykeeper_extension_reports (
    user_uuid   TEXT      NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    device_uuid TEXT      NOT NULL,
    device_type INTEGER   NOT NULL,
    computer    TEXT,
    report      TEXT      NOT NULL,
    reported_at TIMESTAMP NOT NULL,
    revision    BIGINT    NOT NULL,
    audience    TEXT      NOT NULL,
    complete    BOOLEAN   NOT NULL,
    complete_at TIMESTAMP,
    PRIMARY KEY (user_uuid, device_uuid)
);

-- Keykeeper: each flagged extension an organization was told about, or is
-- to be, by computer (the device) and extension id: never more than one
-- event per extension per computer, whichever profile, browser, or account
-- it's in. A report makes at most 20 events in an organization; the rest
-- wait here (`alerted_at` empty) with what was seen, and go out with the
-- organization's next report.
CREATE TABLE keykeeper_extension_alerts (
    org_uuid     TEXT      NOT NULL REFERENCES organizations (uuid) ON DELETE CASCADE,
    device_uuid  TEXT      NOT NULL,
    extension_id TEXT      NOT NULL,
    created_at   TIMESTAMP NOT NULL,
    alerted_at   TIMESTAMP,
    member_uuid  TEXT      NOT NULL,
    user_uuid    TEXT      NOT NULL,
    device_type  INTEGER   NOT NULL,
    ip_address   TEXT      NOT NULL,
    detail       TEXT      NOT NULL,
    PRIMARY KEY (org_uuid, device_uuid, extension_id)
);

-- Keykeeper: whether an organization sees the browser extensions on its
-- people's computers. Without a row, the default: on for one made with the
-- Business preset or an MSP's client, off otherwise.
CREATE TABLE org_extension_inventory (
    org_uuid TEXT    NOT NULL PRIMARY KEY REFERENCES organizations (uuid) ON DELETE CASCADE,
    enabled  BOOLEAN NOT NULL
);
