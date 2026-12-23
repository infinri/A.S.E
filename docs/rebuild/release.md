# Preparing and verifying native releases

Build each archive on the OS and architecture that will run it. The Rust
workflow exercises installation, provider checks and scheduled monitoring.
Retain exact-revision receipts for Ubuntu x86-64 and ARM64, macOS Intel and
Apple silicon, and Windows x86-64 before distribution. The package includes the platform worker definition,
license, Cargo lockfile and operator guides. See [worker management](monitoring.md)
for installation, supervision and shutdown on each platform.

A.S.E. V2 uses the package version from `Cargo.toml`. The executable reports it with `ase --version`; the signed manifest and build SBOM identify the same version. Archive names identify the native host. Use separate staging directories for each commit and platform to avoid confusing similarly named archives. The checksum file can detect a copying error. The signature and independently obtained commit establish which build was approved.

The accepted engineering candidate is `2.0.0-rc.1` at
`bb29b5a081e7311e7cfb3a894d5f554059f51e41`. The retained exact-revision
Linux x86-64 package was staged privately. [Candidate evidence](v2-candidate.md) ·
[Ubuntu 24.04 installation](ubuntu-24-04.md) · [Owner acceptance](v2-owner-acceptance.md)

## Prepare a private candidate

Use a clean checkout of the reviewed commit, Python 3 and the Rust 1.100.1
toolchain. Use a newly named output directory in a private parent directory
outside the checkout. Run at the repository root. The public repository's CI
matrix prepares bundles in each hosted runner's temporary directory. To retain
all five private builds for signing, run this same command on each qualified
native host with an owner-controlled staging directory. Transfer the four
generated files together and record which host and commit produced each set.
Use a separate directory per platform.

```sh
python3 qualification/release.py build /private/staging/ase-candidate
```

The builder records the full commit, native target, compiler and Cargo versions,
locked release command, lockfile checksum and SHA-256 digests of the archive
and build SBOM in `release.json`. The CycloneDX 1.5 inventory contains Cargo
packages observed in the compiler artifact stream, including build-time crates.
It records available license declarations. Native system libraries and
provider binaries installed separately have separate inventories.
[Upstream provider evidence](provider-provenance.md) covers the pinned providers.

## Owner signature and trust

Review the commit, successful native qualification, target, package version,
SBOM and checksums. The owner signs the exact manifest with an authorized
Ed25519 release identity using the existing OpenSSL 3 signing mechanism.
From the candidate directory run

```sh
openssl pkeyutl -sign -rawin -inkey "$SIGNING_KEY" -in release.json -out release.json.sig
```

This produces `release.json.sig`. Provide the authorized public key through
an independently trusted channel in PEM format. Distribute
the intended full commit through the same approved release process. Carry the
archive, SBOM, manifest, detached signature and checksum sidecar together.
Keep staging private until the owner authorizes publication. Record the
fingerprint and authorized commit for each signing event. On rotation, deliver
the replacement key and effective commit through the independent trust channel.
If a key is compromised, withdraw it from active trust, identify affected
commits, and verify a replacement signature from an authorized key before
installation or rollback.

On the destination host, use the verifier from a trusted checkout with the
independently obtained public key and expected commit. Stage files
in a directory writable only by the operator.

```sh
python3 qualification/release.py verify /private/staging/ase-candidate /etc/ase/release-public.pem FULL_GIT_COMMIT
```

Verification checks the manifest signature, release commit,
native archive name, archive bytes and SBOM bytes. The checksum sidecar is a
convenience for transport checks. Install the verified archive after the
command succeeds.

## Upgrade and rollback

1. Verify both candidate and previous release bundles. Retain the previous
   executable, profile, pinned provider configuration and database recovery point.
2. Stop every worker and API writer. Back up the database. Check the restore
   point using the [SQLite rehearsal](local-providers.md) or [server restore
   drill](server-backup.md).
3. Extract to a new private installation directory and select the new executable.
   With writers stopped and the backup verified, run
   `ase --config /path/to/existing/ase.toml init` to apply pending migrations.
   Run `ase --config /path/to/existing/ase.toml doctor` to inspect the migrated
   schema and provider configuration. Confirm the selected inventory, then
   resume monitoring and check worker health.
4. If rollback is required, stop writers, preserve post-upgrade data for
   reconciliation, restore the verified backup into a separate destination,
   and select the previously verified binary and matching profile. Check
   inventory before restarting its worker. A restore to the backup point
   excludes writes made after that point.

For two unsigned candidate directories, rehearse signature verification,
tamper rejection, binary upgrade and SQLite restore using a disposable
local signing identity:

```sh
python3 qualification/signed_upgrade.py PRIOR_DIR PRIOR_FULL_COMMIT CANDIDATE_DIR CANDIDATE_FULL_COMMIT
```

The rehearsal signs temporary copies and removes the test key when it exits.
Production signature acceptance requires the owner's authorized release key
and independently distributed public key. Dispatch the native workflow on the exact release candidate and provide the
previous reviewed commit as its baseline. On an Intel Mac, run the native
installation fixture against the exact candidate archive and run the signed
upgrade rehearsal above against the reviewed Intel baseline. Review the
four hosted receipts and the native Intel receipt before approving all five
bundles. Check routine PR and master results separately. Actions artifacts
retain redacted receipts, manifests, checksums and SBOMs for 30 days. Stage
archives separately on the owner-controlled native hosts above.

On the Intel host, resolve the candidate binary from the clean checkout's
exact commit and pass its archive directory to the installation fixture:

```sh
commit="$(git rev-parse HEAD)"
python3 qualification/native_install.py \
  "target/ase-release-builds/$commit/release/ase" \
  --candidate-dir /private/staging/ase-candidate --verify-service
```

## Local validation

The records below identify their own historical builds. Each new candidate requires its own manifest, checksums, SBOM and qualification results.

On Linux x86-64, the candidate built from f4af2651 had 276 Cargo components
in its build inventory and included notice files for all 275 dependencies. The unsigned archive SHA-256 was
`cbce98d2cd5deb4c6ae9ec4dfd533f6661cc2b6fbff8cbf2df3b7f7305eca6e1`.
The inventory passed the official CycloneDX 1.5 JSON schema, and the SPDX
parser accepted all 276 license expressions. Cargo Audit 0.23.0 checked
the 330 merged-master lockfile entries against 1,629 RustSec advisories at revision
`35cac1c5054654c38bccc4e77818412dd03f1f3d`, with registry yanked
checks enabled. It found zero known vulnerabilities and one unmaintained
dependency notice for chrono, RUSTSEC-2026-0543.
[Schema revision](https://github.com/CycloneDX/specification/tree/c320fc0f0b46873864927d9d5684eea7ba439728/schema).
The signed rehearsal verified native archives from 8fde7ee3 and f4af2651,
rejected both modified archives and restored the prior inventory after
new candidate writes. It used an ephemeral qualification key. The native
workflow also requests actual temporary LaunchAgent and Windows Scheduled
Task registration, startup, restart and removal on their respective hosts.

The archive includes license and notice files from the Cargo sources under
`third-party/`. The signed manifest lists components with no discovered
notice file so the owner can review gaps. Three Linux crates omit upstream
notice material from their crate archives. Supplemental files are copied from
the release revisions recorded in the crates' Cargo VCS metadata:

- [CycloneDX macros 0.1.0 upstream notices](https://github.com/CycloneDX/cyclonedx-rust-cargo/tree/649dcba64d9e0e34e233450e0f1e7b96ea95d02d).
- [deb-version 0.1.1 upstream license](https://github.com/FauxFaux/deb-version/blob/42c0e61f62b6776fa1bd77b0da3327fa31dcc1c4/LICENSE.MIT).
- [purl 0.1.6 upstream license](https://github.com/phylum-dev/purl/blob/93152aae4005766d3ea7dcd0e5d8beaee3f0fad8/LICENSE).

The macOS target dependency tree also includes objc2-core-foundation and
objc2-system-configuration 0.3.2. Their crate archives omit their shared
upstream license notice. Their packaged copies preserve the upstream
explanation of how the declarations relate to Apple SDK-derived bindings.
[objc2 upstream notice](https://github.com/madsmtm/objc2/blob/7b1abfd750a2cacaea71d6a56ecfb83cb7de560b/LICENSE.md).

On Linux x86-64, the 9a3fc804 candidate produced archive SHA-256
`d3c1c84bf2f55bf02541b93462d3b03de3718669eb9239026d4bbb7b34fed14e`.
It passed the CycloneDX 1.5 schema and SPDX parsing for 286 components
and included notice files for all 285 dependencies. A Cargo tree preflight
found notice material for each normal and build dependency across all five
platforms. The Linux trees each contained 286 total components, both macOS
trees 293 and Windows 290. The 345-entry lockfile
passed Cargo Audit at the same advisory revision, with the same chrono
notice. Disposable signatures covered both the f4af2651 and 9a3fc804
archives in a successful tamper, upgrade and SQLite rollback rehearsal.
Fresh installation from the staged candidate passed offline provider
provisioning, private Git and OCI acquisition, refresh, scheduled scanning
and idle restart.

The Linux x86-64 candidate was built on Ubuntu 24.04.3. ELF inspection
found glibc symbols through GLIBC_2.39 and runtime links to the platform
loader, libc, libm, libgcc_s and libz. Use a qualified native OS image
with its matching runtime libraries.

A disposable user unit using the packaged Linux service definition ran
9a3fc804 with a private offline profile. The profile and SQLite file had
mode 0600. The active unit reported UMask 0077 and NoNewPrivileges. Killing
its worker process caused systemd to restart it with a new process ID. The
unit was stopped and removed after the trial.

## PR #37 merged candidate rehearsal

The native [PR #37 qualification](https://github.com/infinri/A.S.E/actions/runs/48629212182)
completed candidate packaging, native installation and signed upgrade and
restore on the five supported configurations. The PR head and the merge
commit have the same source tree
`6489194bcbf07b298dac27a8855a9ce4599377dc`. The workflow signatures use
disposable keys. The exact-merge runs are linked in the
[engineering matrix](engineering-completion.md#integrated-baseline).

On Linux x86-64, the clean worktree at merge commit
`36f29db6a8a3d039d0382acd335a0ddb33a9420a` produced the following local
candidate:

| Item | SHA-256 |
| --- | --- |
| Native archive | `64e63f3b3955fd9150a83b1eec47caaa7d205b62ed802ffe075e0cac7d1b9142` |
| Build inventory | `f2f8f78e4baa773adf7392516c07d5faa1a97f310fc4c30439c970540f0c312a` |
| Cargo.lock | `e3328ae6666002757d34e04f77845ffec14a12fcb170adff97fce95c1ff74f59` |

The manifest archive and inventory hashes agreed with the generated files.
The 290-component inventory passed the [CycloneDX 1.5 schema](https://github.com/CycloneDX/specification/tree/c320fc0f0b46873864927d9d5684eea7ba439728/schema). It had no missing notice entries, and the archive
contained third-party notice material for each of its 289 dependencies.
For each supported target, `cargo tree --locked --target TARGET -e normal,build`
and locked Cargo metadata provided the dependency coordinates. The release
builder's notice discovery found notice material and a declared license
expression for every selected dependency. Counts from the Linux qualification
host were 289 on each Linux target, 296 on each macOS target and 293 on
Windows. Native build inventories remain the record of what each compiler
actually emitted.

Cargo Audit 0.23.0 ran with yanked-crate checks enabled, using RustSec database
revision `b6bd079d7ce4e1ea314929f0f34728f9a4bef488`. It returned zero known
vulnerabilities on the 349 lockfile dependencies and the existing
[RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html)
maintenance notice for chrono 0.4.45. No fixed upgrade is listed. The notice
remains tracked as maintenance evidence. Owner retention of the authorized
archives, production signing and publication are O7.

## V2 version decision

The integrated presentation change moved the candidate from
`2.1.0-rc.1` to `2.0.0-rc.1`. Keep the latter on the engineering candidate.
The first stable V2 tag is proposed as `v2.0.0`, pending release-owner
approval. After acceptance, advance the package and its lockfile entry to
`2.0.0`, follow the [owner checklist](v2-owner-acceptance.md), and rerun
all checks against the exact stable revision. The previous public release
remains `v1.0.0` until the owner authorizes distribution.
