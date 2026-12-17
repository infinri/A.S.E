CREATE TABLE advisory_occurrence_history (
    occurrence_id BIGINT NOT NULL,
    evaluation_id BIGINT NOT NULL,
    state VARCHAR(16) CHARACTER SET ascii COLLATE ascii_bin NOT NULL
        CHECK (state IN ('observed', 'withdrawn', 'not_observed')),
    baseline BOOLEAN NOT NULL,
    PRIMARY KEY (occurrence_id, evaluation_id),
    FOREIGN KEY (occurrence_id) REFERENCES advisory_occurrences(id) ON DELETE CASCADE,
    FOREIGN KEY (evaluation_id) REFERENCES advisory_evaluations(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE INDEX advisory_occurrences_by_state_evaluation ON advisory_occurrences(state_evaluation_id);

INSERT INTO advisory_occurrence_history (occurrence_id, evaluation_id, state, baseline)
SELECT id, state_evaluation_id, state, TRUE FROM advisory_occurrences;
