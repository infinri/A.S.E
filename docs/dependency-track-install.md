# Installing Dependency-Track (one-time, on the chosen host)

> Historical PHP/Dependency-Track documentation. For standalone A.S.E. V2, see [getting started](getting-started.md).

Dependency-Track ships as containers; these are plain docker commands, no compose file.
Run on the host infra designates. All ports bind to localhost; front with the standard
reverse proxy for real access.

    docker network create dtrack

    docker run -d --name dtrack-postgres --network dtrack \
      -e POSTGRES_DB=dtrack -e POSTGRES_USER=dtrack \
      -e POSTGRES_PASSWORD=<generated, store in password manager> \
      -v dtrack-postgres:/var/lib/postgresql \
      --restart unless-stopped postgres:18-alpine

    docker run -d --name dtrack-apiserver --network dtrack \
      -e DT_DATASOURCE_URL=jdbc:postgresql://dtrack-postgres:5432/dtrack \
      -e DT_DATASOURCE_USERNAME=dtrack \
      -e DT_DATASOURCE_PASSWORD=<same password> \
      -v dtrack-apiserver:/data \
      -p 127.0.0.1:8080:8080 \
      --restart unless-stopped ghcr.io/dependencytrack/apiserver:5.0.0

    docker run -d --name dtrack-frontend --network dtrack \
      -e API_BASE_URL=http://localhost:8080 \
      -p 127.0.0.1:8081:8080 \
      --restart unless-stopped ghcr.io/dependencytrack/frontend:5.0.0

First boot pulls vulnerability feeds; allow time before findings appear.

## Enable OSV (required, once)

A fresh 5.0.0 instance mirrors only NVD and EPSS. NVD matches by CPE, so composer and
npm components produce zero findings until the OSV source is enabled, and silence here
looks exactly like "no vulnerabilities". 5.0.0 has no UI or API for this; run:

    bin/dtrack-enable-osv.sh                # defaults: Packagist,npm ecosystems

The OSV mirror runs at the next 03:00 UTC cron; the script header documents how to
force an immediate mirror. Verify afterwards in the logs:

    docker logs dtrack-apiserver 2>&1 | grep 'vulnDataSourceName=osv'

## Bootstrap (browser, once)

1. http://localhost:8081, admin/admin, forced password change; store the credential.
2. Create team `automation`, permissions: BOM_UPLOAD, PROJECT_CREATION_UPLOAD,
   VIEW_PORTFOLIO, VIEW_VULNERABILITY (the read permissions serve `bin/ase-alert`).
3. Generate an API key on that team: this is DTRACK_API_KEY in A.S.E's .env.
4. Verify feed sync under Administration > Vulnerability Sources.
5. Smoke test: `curl -s -o /dev/null -w '%{http_code}\n' http://localhost:8080/api/version` expecting 200.

## Backup

Nightly cron on the host:

    docker exec dtrack-postgres pg_dump -U dtrack dtrack | gzip > /backup/dtrack-$(date +%F).sql.gz

Rehearse a restore once before relying on it.
