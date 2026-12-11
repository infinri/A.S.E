# Local artifact inventory

Register an operator-trusted executable or archive as a regular file and let the pinned Syft provider inspect its bytes.

```sh
ase add /trusted/releases/application.jar --source-kind file
ase discover --target "$TARGET_ID" --trusted-source
ase inventory --target "$TARGET_ID"
ase coverage --target "$TARGET_ID"
```

Use the ID returned by `add`. To inspect a file for an existing target, use `ase discover /trusted/releases/application.jar --target "$TARGET_ID" --source-kind file --trusted-source`. The existing `oci-archive` source kind handles OCI image archives. The worker can refresh a registered file with `ase schedule set --target "$TARGET_ID" --every-seconds 3600 --refresh-inventory` and `ase run-due --trusted-local-providers`. Changing the saved path requires registering the new path.

Discovery stages at most 512 MiB of input in a private directory and runs the verified Syft executable. It preserves the basename so the provider can select file catalogers and record evidence paths. A.S.E. saves Syft's CycloneDX result and gives it an unknown deployment context. If the signature launcher is configured, A.S.E. appends its receipt to the document's file subject. The executable or archive is not run. The provider reads with the worker's normal permissions and uses its normal parser and archive expansion resources. [Supported Syft sources](https://github.com/anchore/syft/wiki/supported-sources)

The normalized inventory, API inventory endpoint and dashboard show reported hashes and component identification evidence. For Syft this includes the emitting cataloger, metadata type and available file, image-layer or archive locations. The raw view retains the complete report. If an imported CycloneDX document provides identity methods, tool references and confidence scores, the normalized view preserves those claims. Syft file discovery may have no confidence score. A digest fingerprints the observed bytes. Package notes, archive metadata and classifier matches remain provider claims, and a classifier match can be heuristic. [Syft binary catalogers](https://oss.anchore.com/docs/capabilities/binary/) · [Syft Java archives](https://oss.anchore.com/docs/capabilities/java/)

Syft coverage depends on catalogers and evidence present in each artifact. The fixture qualifies a compiled ELF with an embedded RPM package note, a Maven package bundled inside a JAR, and the Go module identity embedded in the pinned Syft executable. It also checks an unlabelled ELF, which produces a fingerprint and zero eligible OSV package selectors. Legacy binaries without supported evidence, general stripped-binary fingerprint matching, and comparative identification accuracy against commercial databases are open. Package discovery and scanning use distinct provider coverage.

The native qualification runs the fixture with the pinned provider installed by A.S.E. To repeat it independently, use the verified provider executable and its expected executable SHA-256. The fixture requires Python 3. On Linux the compiled ELF case also requires a C compiler and GNU objcopy.

```sh
python3 rust/qualification/binary_inventory.py /absolute/path/to/ase \
  --syft /absolute/path/to/syft --syft-sha256 "$SYFT_SHA256"
```

## Reproduce the Syft and Trivy comparison

The [qualification harness](../../rust/qualification/binary_inventory.py)
runs Syft through A.S.E. and Trivy in catalog-only mode against separate
copies of the same files. Provision the Trivy Java index before scanning.
The comparison turns off index updates, dependency lookups, version checks
and telemetry. Missing Java index input is reported as an unrun comparison.

```sh
trivy --cache-dir "$TRIVY_CACHE" rootfs --download-java-db-only \
  --skip-version-check --disable-telemetry --no-progress
python3 rust/qualification/binary_inventory.py target/debug/ase \
  --syft "$SYFT" --syft-sha256 "$SYFT_SHA256" \
  --trivy "$TRIVY" --trivy-sha256 "$TRIVY_SHA256" --trivy-cache "$TRIVY_CACHE"
```

Linux x86-64 results for Syft 1.57.2 and Trivy 0.69.3:

| Fixture and expected evidence | A.S.E. with Syft | Trivy rootfs CycloneDX |
| --- | --- | --- |
| ELF with an RPM package note for `binary-evidence@1.2.3-4` | Exact RPM package and cataloger location | No package URL |
| Stripped Syft executable with Go build information | Exact Syft 1.57.2 and mergo 1.0.2 labels | Both labels matched |
| Maven JAR embedded in a boot archive | Exact 1.2.3 and nested path | Exact 1.2.3 |
| Two embedded Maven JARs with the same name at distinct versions | 1.2.3 and 2.0.0 with separate paths | Both versions retained |
| ELF without package metadata | Observed file hash, zero eligible package selectors | No package URL |

The qualified executable SHA-256 values were
`17cc40c1e40dbfdeb8c84b6d9928909bceb793f22e8a8023ef408625f1d96ec5` for Syft
and `8266084a71d2e6a2333bc2c69b91c93c26dee9ef39ac2587ace2df54cc9b746b`
for Trivy. The Trivy Java index database file SHA-256 was
`d565aada87ea380a798d290007198f20b0da36be28934f2caf329864b77f656f`.
Both executables came from upstream release archives whose
checksums matched the upstream release manifests. Go labels are scoped to
the published artifact and its [release dependency declaration](https://github.com/anchore/syft/blob/v1.57.2/go.mod).
The harness validates the labelled coordinates and counts provider output.
Those counts do not measure overall precision or recall. The stripped Go
binary retains build metadata. Bare stripped binaries with no identity
metadata and broader vendored fingerprint matching are still open.

## Specialized version signatures on OpenSSL ELF files

The [CVE Binary Tool 3.4](https://pypi.org/project/cve-bin-tool/3.4/)
version scanner ran only its OpenSSL checker against three files from the
local OpenSSL 3.5.10 build on Debian 13, Linux x86-64. The version scanner
reads ELF metadata and strings without running the candidate files. This
comparison leaves vulnerability database validation out of scope.

| Artifact | SHA-256 | A.S.E. with Syft 1.57.2 | CVE Binary Tool 3.4 |
| --- | --- | --- | --- |
| OpenSSL executable | `f2c0a1d66c49d2c4ba6988afaa4e44a3218846152c9f2fdfe9e7680e19854a76` | `pkg:generic/openssl@3.5.10` | OpenSSL 3.5.10 candidate |
| Stripped `libcrypto.so.3` | `95b6c56e628dbd98abd9b4a3c1b1e9784352d9209a05d29eb31e11aeb20178ab` | File fingerprint, no package URL | OpenSSL 3.5.10 candidate |
| Stripped `libssl.so.3` | `3a1d053113aa86882196c6d649222261e2e12cb5bc279a434952124cc4fcff20` | File fingerprint, no package URL | No candidate |

The specialized checker found a version string in a shared library where
the Syft file catalog did not assign a package URL. The checker supplies
vendor, product and version candidates. A version string does not establish
the distribution package, revision, publisher or deployable component
identity. Missing or conflicting signatures remain unknown. The candidate
is separate evaluation evidence and does not create an A.S.E. inventory
component.

```sh
python3 -m venv /tmp/ase-cve-binary-qualification
/tmp/ase-cve-binary-qualification/bin/pip install cve-bin-tool==3.4
/tmp/ase-cve-binary-qualification/bin/python rust/qualification/openssl_catalog.py \
  target/debug/ase --syft "$SYFT" --syft-sha256 "$SYFT_SHA256" \
  /usr/bin/openssl /usr/lib/x86_64-linux-gnu/libcrypto.so.3 /usr/lib/x86_64-linux-gnu/libssl.so.3
```

## Configure offline signature evidence

A.S.E. can supplement trusted Syft file discovery with a pinned CVE Binary
Tool 3.4 launcher. Install the provider into a dedicated Python environment
and keep that environment under operator control. The generated launcher
records the absolute interpreter path. A.S.E. verifies the launcher bytes
before executing a private copy.

```sh
python3 -m venv /opt/ase-signatures
/opt/ase-signatures/bin/python -m pip install cve-bin-tool==3.4
/opt/ase-signatures/bin/python bin/ase-cve-binary-tool.py \
  --install-launcher /opt/ase-signatures/bin/ase-cve-binary-tool
sha256sum /opt/ase-signatures/bin/ase-cve-binary-tool
```

Add the launcher beside the existing Syft provider in the A.S.E. profile.

```toml
[providers.cve_binary_tool]
executable = "/opt/ase-signatures/bin/ase-cve-binary-tool"
sha256 = "<launcher SHA-256>"
```

The launcher runs the upstream version checkers on ELF files up to 128 MiB
without initializing the CVE database. The SQLite checker is unavailable in
this offline profile because loading that checker can refresh its version
map. The receipt lists other unavailable checkers and records the number
that ran. Input format, size limit, launcher failure and a completed scan
without a signature have distinct states. The generated Python launcher
requires a POSIX executable script environment.

Trusted file discovery and scheduled refresh save the supplemental receipt
alongside Syft's CycloneDX evidence. The normalized inventory, inventory API
and dashboard expose its artifact digest, provider version, checkers,
signature candidates and confidence. Filename hints can carry an unknown
version. Multiple competing versions or checker identities retain
ambiguity. Signature candidates never populate a package URL or change
advisory matching eligibility. A dynamic consumer can reference a library at
runtime without embedding the library's version evidence. Analyze the
library artifact separately where available.

Run the Linux qualification with the pinned Syft executable, the installed
launcher, the C toolchain, pkg-config, and an OpenSSL development package
with both static and shared libraries. Supply a JDK compiler for the nested
application package fixture.

```sh
python3 rust/qualification/binary_signatures.py target/debug/ase \
  --syft "$SYFT" --syft-sha256 "$SYFT_SHA256" \
  --launcher "$SIGNATURE_LAUNCHER" --launcher-sha256 "$SIGNATURE_LAUNCHER_SHA256" \
  --openssl-shared /usr/lib/x86_64-linux-gnu/libcrypto.so.3 \
  --openssl-static /usr/lib/x86_64-linux-gnu/libcrypto.a \
  --openssl-version 3.5.10 --javac /absolute/path/to/javac
```

The harness strips the compiled ELF inputs, checks the linker metadata,
checks exact candidate versions and ambiguity, compares the Syft selectors
on the same bytes, and exercises scheduled refresh, provider-pin failure and
authenticated inventory access. A nested Maven fixture embeds a compiled Java
class in two library archives and checks the version and path of each Syft
identity while the supplemental ELF checker reports unsupported format.

The Linux x86-64 qualification used Syft 1.57.2, CVE Binary Tool 3.4,
OpenSSL 3.5.10, GCC 14.2.0 and OpenJDK 21.0.13.1. The launcher ran 364
checkers and excluded the SQLite checker. The upstream libcrypto shared
file SHA-256 was
`95b6c56e628dbd98abd9b4a3c1b1e9784352d9209a05d29eb31e11aeb20178ab`
and the static archive SHA-256 was
`b88d834f50faece6a64217978710dfaa157b9f488460f14c8620087596649b3b`.

| Qualified input | Syft package selectors | Supplemental result |
| --- | --- | --- |
| Stripped executable with vendored libcrypto linked statically | None | OpenSSL 3.5.10 embedded signature candidate |
| Stripped vendored libcrypto shared library | None | OpenSSL 3.5.10 embedded signature candidate |
| Stripped executable dynamically linked to libcrypto | None | No signature reported |
| Stripped executable with two fixture version markers | None | Both synthetic versions retained with ambiguous confidence |
| Identical stripped ELF bytes under an OpenSSL-like filename and a neutral filename | None | Unknown version filename candidate for the former, no signatures reported for the latter |
| Application archive with two nested compiled Maven libraries | Exact 1.2.3 and 2.0.0 package URLs and nested paths | Unsupported supplemental format |
| Unlabelled text | None | Unsupported supplemental format |

The scheduled rerun replaced the prior fingerprint and evidence after the
underlying file changed. An unverified launcher pin left the Syft inventory
available with a provider-unavailable receipt. The authenticated API returned
the same evidence the CLI read from the selected inventory, and the dashboard
asset exposes that evidence. These outcomes qualify the labelled cases.
Signature-based identification of arbitrary stripped binaries remains limited
by the evidence present in their bytes and the checkers available offline.
