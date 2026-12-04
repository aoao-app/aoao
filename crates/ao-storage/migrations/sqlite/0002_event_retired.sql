-- An event that has no deliveries left gets a retirement timestamp here; after
-- the grace window the event row itself is deleted. The timestamp must live in
-- a side table because `events` forbids UPDATE.

CREATE TABLE event_retired (
    event_id    INTEGER PRIMARY KEY REFERENCES events (id) ON DELETE CASCADE,
    orphaned_at INTEGER NOT NULL
);
