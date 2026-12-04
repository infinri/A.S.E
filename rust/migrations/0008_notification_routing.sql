ALTER TABLE notification_deliveries ADD COLUMN urgent_priority INTEGER
    CHECK (urgent_priority IN (1, 2));

CREATE TABLE notification_watermarks (
    occurrence_id INTEGER NOT NULL REFERENCES advisory_occurrences(id) ON DELETE CASCADE,
    destination TEXT NOT NULL CHECK (length(destination) BETWEEN 1 AND 64),
    urgent_priority INTEGER NOT NULL CHECK (urgent_priority IN (1, 2)),
    PRIMARY KEY (occurrence_id, destination)
);

CREATE INDEX advisory_occurrences_by_last_match ON advisory_occurrences(last_match_evaluation_id);
