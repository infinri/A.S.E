# Local artifact inventory

Register an operator-trusted executable or archive as a regular file and let the pinned Syft provider inspect its bytes.

```sh
ase add /trusted/releases/application.jar --source-kind file
ase discover --target "$TARGET_ID" --trusted-source
ase inventory --target "$TARGET_ID"
ase coverage --target "$TARGET_ID"
```

Use the ID returned by `add`. To inspect a file for an existing target, use `ase discover /trusted/releases/application.jar --target "$TARGET_ID" --source-kind file --trusted-source`. The existing `oci-archive` source kind handles OCI image archives. The worker can refresh a registered file with `ase schedule set --target "$TARGET_ID" --every-seconds 3600 --refresh-inventory` and `ase run-due --trusted-local-providers`. Changing the saved path requires registering the new path.

Discovery stages at most 512 MiB of input in a private directory and runs the verified Syft executable. It preserves the basename so the provider can select file catalogers and record evidence paths. A.S.E. saves Syft's original CycloneDX result and gives it an unknown deployment context. The executable or archive is not run. The provider reads with the worker's normal permissions and uses its normal parser and archive expansion resources. [Supported Syft sources](https://github.com/anchore/syft/wiki/supported-sources)

The normalized inventory, API inventory endpoint and dashboard show reported hashes and component identification evidence. For Syft this includes the emitting cataloger, metadata type and available file, image-layer or archive locations. The raw view retains the complete report. If an imported CycloneDX document provides identity methods, tool references and confidence scores, the normalized view preserves those claims. Syft file discovery may have no confidence score. A digest fingerprints the observed bytes. Package notes, archive metadata and classifier matches remain provider claims, and a classifier match can be heuristic. [Syft binary catalogers](https://oss.anchore.com/docs/capabilities/binary/) · [Syft Java archives](https://oss.anchore.com/docs/capabilities/java/)

Syft coverage depends on catalogers and evidence present in each artifact. The fixture qualifies a compiled ELF with an embedded RPM package note, a Maven package bundled inside a JAR, and the Go module identity embedded in the pinned Syft executable. It also checks an unlabelled ELF, which produces a fingerprint and zero eligible OSV package selectors. Legacy binaries without supported evidence, general stripped-binary fingerprint matching, and comparative identification accuracy against commercial databases are open. Package discovery and scanning use distinct provider coverage.

The native qualification runs the fixture with the pinned provider installed by A.S.E. To repeat it independently, use the verified provider executable and its expected executable SHA-256. The fixture requires Python 3. On Linux the compiled ELF case also requires a C compiler and GNU objcopy.

```sh
python3 rust/qualification/binary_inventory.py /absolute/path/to/ase \
  --syft /absolute/path/to/syft --syft-sha256 "$SYFT_SHA256"
```
