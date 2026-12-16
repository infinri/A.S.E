CREATE TABLE advisory_occurrence_history (
    occurrence_id INTEGER NOT NULL REFERENCES advisory_occurrences(id) ON DELETE CASCADE,
    evaluation_id INTEGER NOT NULL REFERENCES advisory_evaluations(id) ON DELETE CASCADE,
    state TEXT NOT NULL CHECK (state IN ('observed', 'withdrawn', 'not_observed')),
    baseline BOOLEAN NOT NULL,
    PRIMARY KEY (occurrence_id, evaluation_id)
);

CREATE INDEX advisory_occurrence_history_by_evaluation ON advisory_occurrence_history(evaluation_id);
CREATE INDEX advisory_occurrences_by_state_evaluation ON advisory_occurrences(state_evaluation_id);

INSERT INTO advisory_occurrence_history (occurrence_id, evaluation_id, state, baseline)
SELECT id, state_evaluation_id, state, TRUE FROM advisory_occurrences;
