# Qualifying native provider publisher signatures

On December 8, 2026, Cosign verified Anchore's signed checksum manifests
for Syft 1.57.2 and Grype 0.122.0. All 11 archives supported by the
A.S.E. installer matched both their signed manifest entries and the exact
SHA-256 values in `rust/src/provider_install.rs`. Verification used the
archive bytes, including the two Linux amd64 archives used in the
monitoring trial. The table records Sigstore certificate claims and
transparency log entries for these particular releases.

| Release | Verified workflow commit | Rekor log index | Authenticated archives |
| --- | --- | ---: | --- |
| [Syft 1.57.2](https://github.com/anchore/syft/releases/tag/v1.57.2) | `1a72047fd46c72e0a12ee77e24b23d2316753d08` | 3933780006 | Linux, macOS and Windows on amd64 and arm64 |
| [Grype 0.122.0](https://github.com/anchore/grype/releases/tag/v0.122.0) | `4419483072181b643c3efde0fd15b9113d88887f` | 3934389919 | Linux and macOS on amd64 and arm64, Windows on amd64 |

The required issuer was `https://token.actions.githubusercontent.com`.
The exact certificate identities were
`https://github.com/anchore/syft/.github/workflows/release.yaml@refs/heads/main`
and
`https://github.com/anchore/grype/.github/workflows/release.yaml@refs/heads/main`.
Both published Sigstore v0.3 bundles contain a Fulcio certificate, Rekor
inclusion evidence and an RFC 3161 timestamp. The verifier checked the
timestamp, signature, workflow identity, workflow commit and bundled
transparency evidence against the public Sigstore trust material. These
checks establish publisher identity and archive integrity. Source-to-binary
reproducibility and successful execution on each native OS require separate
evidence. Grype did not publish a Windows arm64 archive for this version.
[Anchore verification guide](https://oss.anchore.com/docs/installation/verification/)

## Reproduce the qualification

Stage a trusted Cosign verifier, Python 3.11 or later, and the provider archives
listed in the table. Preserve each official filename. Also stage the
`TOOL_VERSION_checksums.txt` and `TOOL_VERSION_checksums.txt.sigstore.json`
files from each provider's release. Use a new directory for the staged assets.
The qualified Linux amd64 Cosign 3.1.6 binary matched GitHub's official
release asset SHA-256
`318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6`.
[Cosign 3.1.6](https://github.com/sigstore/cosign/releases/tag/v3.1.6)

Initialize trust from the verifier's embedded production TUF root on a
connected staging machine. Sigstore's production TUF mirror authenticated
the `trusted_root.json` target. At qualification, TUF root version 16
had file SHA-256
`f1560a649c25d2f0495780da557facfdf2b612493acc45fdd95d8bbf2c26b96c`.
The verified target file had SHA-256
`6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66`.
Retain that target with the bundles for an exact offline replay. A later
TUF refresh can legitimately produce a newer target.

```sh
export TUF_ROOT="$STAGE/tuf"
"$COSIGN" initialize
TRUSTED_ROOT="$TUF_ROOT/tuf-repo-cdn.sigstore.dev/targets/trusted_root.json"
python3 rust/qualification/provider_provenance.py "$STAGE" \
  --cosign "$COSIGN" --trusted-root "$TRUSTED_ROOT"
```

The second command sequence verifies locally staged inputs without running
a provider executable. It prints the digest and name of each accepted
archive. The recorded run rejected a changed archive, a modified checksum
manifest, and an incorrect workflow commit. The two authenticated checksum
manifest SHA-256 values were
`73e421a829285be9a2af92d56ff93d8287c34f0515eaac7c2081f06031cab4bd`
for Syft and
`e9bacbd2c4113cbabdc48149c2af5aabfa3f518569c0059ceae5f7de8ba96f48`
for Grype. Run this qualification again when changing provider pins.
