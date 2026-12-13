ALTER TABLE evaluation_schedules
ADD COLUMN rematch_observation_id INTEGER REFERENCES inventory_observations(id);

CREATE INDEX provider_scans_by_observation_and_provider
ON provider_scans(observation_id, provider);
