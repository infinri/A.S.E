CREATE TABLE api_audit (
    id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    started_at BIGINT NOT NULL,
    finished_at BIGINT,
    principal TEXT NOT NULL,
    request_method TEXT NOT NULL,
    route_template TEXT NOT NULL,
    resource_ids TEXT NOT NULL,
    http_status BIGINT
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4;
