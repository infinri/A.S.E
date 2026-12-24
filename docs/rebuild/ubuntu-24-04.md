# Install A.S.E. V2.0.0 on Ubuntu 24.04

Use a dedicated, unprivileged operator account on an isolated pilot server. Start with SQLite, one worker and one trusted local project. For a small pilot of up to five similar projects, the constrained reference used 1 vCPU and 2 GiB. Provision 16 GiB of usable application data space, or 24 GiB when raw catalog refresh inputs or local backups share the volume. Budget the OS, source or OCI extraction space and independent backup retention separately. Concurrent production load and recovery still require owner acceptance. [Sizing evidence](storage-management.md#volume-requirements) · [Constrained trial](deployment-feasibility-2026-12.md)

## Build the source-only release

V2.0.0 is published as source; signed native bundles are not yet available. For evaluation, use the [locked source build](development-testing.md#build-and-initialize) and verify the full tag commit (`f979acf2cc826e99330e951aafc0aaafdc99d488`). From the reviewed checkout, install the built binary under the operator account:

```sh
cargo +1.100.1 build --locked --release --bin ase
install -d -m 0700 "$HOME/.local/bin"
install -m 0755 target/release/ase "$HOME/.local/bin/ase"
export PATH="$HOME/.local/bin:$PATH"
bundle="$PWD/packaging"
ase --version
```

Then continue at [Initialize and scan](#initialize-and-scan).

## Verify and install a future signed private package

Use this alternative only when an owner-authorized, matching signed bundle is available.

1. Run `uname -m` on the server. Obtain the matching Ubuntu archive, manifest, signature, SBOM and checksum together from the maintainer. Obtain the authorized public key and full expected V2.0.0 commit independently. Use an archive qualified for the host architecture.
2. Use Python 3 and OpenSSL 3 to verify the package against the authorized key and commit. In the commands below, replace the verifier path with the trusted checkout location, and stage the bundle in `$HOME/ase-staging`. Continue after verification succeeds. [Trust and verification](release.md#owner-signature-and-trust)
3. For a source-only evaluation, build the same commit on a matching Ubuntu 24.04 build host with Rust 1.100.1, a C toolchain and the locked dependencies. Use `cargo +1.100.1 build --locked --release --bin ase` after checking the full commit. Use the resulting binary and the checkout's `packaging/ase-monitor.service` for the pilot. [Source build instructions](development-testing.md#build-and-initialize)

```sh
set -e
umask 077
commit=FULL_V2_RELEASE_COMMIT
stage="$HOME/ase-staging"
python3 /path/to/trusted/A.S.E/qualification/release.py verify \
  "$stage" /etc/ase/release-public.pem "$commit"

bundle="$HOME/ase-bundles/$commit"
mkdir -p "$HOME/ase-bundles" "$HOME/.local/bin"
mkdir "$bundle"
tar -xzf "$stage/ase-linux-$(uname -m).tar.gz" -C "$bundle"
install -m 0755 "$bundle/ase" "$HOME/.local/bin/ase"
export PATH="$HOME/.local/bin:$PATH"
ase --version
```

Expect `ase 2.0.0`. The install path above is for a fresh account. On an existing instance, follow [upgrade and rollback](release.md#upgrade-and-rollback) first.

## Initialize and scan

Run under the operator account. Replace the project path with an authorized, readable checkout. The download option obtains the pinned Syft and Grype releases and initial catalog. Use the offline setup with verified archives and a current schema 6 catalog if egress is restricted. [Offline setup](development-testing.md#build-and-initialize)

```sh
umask 077
install -d -m 0700 "$HOME/.ase"
export ASE_CONFIG="$HOME/.ase/monitor.toml"
export ASE_BROWSER_AUTH_DB="$HOME/.ase/browser-auth.db"
ase init --setup "$ASE_CONFIG" --driver sqlite --allow-download --enable-local-worker
ase provider verify syft
ase provider verify grype
ase doctor
ase add /absolute/path/to/trusted-project --owner platform --monitor-local
ase start --once
ase doctor
ase auth init --username admin
```

Check for a succeeded assessment with a Grype evaluation ID. Review the provider coverage and schedule. Keep the profile, database and browser credentials in the private data directory.

## Run the worker and access the dashboard

From the same shell, install the supplied user service and start the loopback dashboard. For a source build set `bundle` to the checkout's `packaging` directory first. An administrator can run `sudo loginctl enable-linger ase-operator` with the actual account name if the worker must survive logout. [Worker service management](monitoring.md#run-the-linux-worker-under-systemd)

```sh
install -d "$HOME/.config/systemd/user"
install -m 0644 "$bundle/ase-monitor.service" "$HOME/.config/systemd/user/"
systemctl --user daemon-reload
systemctl --user enable --now ase-monitor.service
systemctl --user status ase-monitor.service
ase serve --port 8787
```

The dashboard stays up while `ase serve` runs. From the operator workstation, forward the loopback port over an authorized SSH connection and open `http://127.0.0.1:8787` in the browser. Sign in with the local administrator account.

```sh
ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 ase-operator@your-ubuntu-host
```

For a managed multi-user dashboard, use the documented gateway and organization isolation setup after owner approval. [OIDC gateway](oidc-gateway.md) · [Organization deployment](organization-deployment.md)

## Preserve the recovery point

Stop the worker and dashboard and close other database clients. Back up the private data directory, including the SQLite monitoring and browser-auth databases and their sidecar files, to protected storage. Keep the verified binary and catalog configuration. Restore to a separate private directory and confirm provider health, target and schedule counts, and dashboard sign-in before accepting the recovery point. Before moving across migrations, retain the previous binary with its own pre-upgrade database and profile. [Restore checklist](../getting-started.md#back-up-recover-and-uninstall) · [Owner handoff](v2-owner-acceptance.md)
