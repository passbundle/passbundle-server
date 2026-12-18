-- Keykeeper: the browser extensions on the computers of an organization's
-- people (DESIGN.md, "Browser extension management"). A member's desktop app
-- reads each browser profile's extensions (never history, browsing data, or
-- an extension's storage) and sends them for the computer: one row per
-- account and device, replaced by each report. Kept only while an
-- organization the person has joined sees them, and only the fields the
-- server checked (`report`, JSON).
CREATE TABLE keykeeper_extension_reports (
    user_uuid   TEXT      NOT NULL REFERENCES users (uuid) ON DELETE CASCADE,
    device_uuid TEXT      NOT NULL,
    device_type INTEGER   NOT NULL,
    computer    TEXT,
    report      TEXT      NOT NULL,
    reported_at TIMESTAMP NOT NULL,
    PRIMARY KEY (user_uuid, device_uuid)
);

-- Keykeeper: the flagged extensions an organization was alerted about, by
-- computer (the device) and extension id: never more than one event per
-- extension per computer, whichever profile, browser, or account it's in.
CREATE TABLE keykeeper_extension_alerts (
    org_uuid     TEXT      NOT NULL REFERENCES organizations (uuid) ON DELETE CASCADE,
    device_uuid  TEXT      NOT NULL,
    extension_id TEXT      NOT NULL,
    created_at   TIMESTAMP NOT NULL,
    PRIMARY KEY (org_uuid, device_uuid, extension_id)
);

-- Keykeeper: whether an organization sees the browser extensions on its
-- people's computers. Without a row, the default: on for one made with the
-- Business preset or an MSP's client, off otherwise.
CREATE TABLE org_extension_inventory (
    org_uuid TEXT    NOT NULL PRIMARY KEY REFERENCES organizations (uuid) ON DELETE CASCADE,
    enabled  BOOLEAN NOT NULL
);
