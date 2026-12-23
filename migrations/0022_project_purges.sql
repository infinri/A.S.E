CREATE TABLE project_purges (
    target_id INTEGER PRIMARY KEY
);

CREATE VIEW target_id_floor AS
SELECT max(coalesce((SELECT max(id) FROM targets), 0),
           coalesce((SELECT max(target_id) FROM project_purges), 0)) AS id;
