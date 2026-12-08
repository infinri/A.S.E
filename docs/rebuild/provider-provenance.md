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

## Verify a publisher's release artifact

Use `ase verify-artifact` for a release containing a SHA-256 manifest signed with a Sigstore bundle. Obtain the trusted root, Cosign executable digest, expected issuer and signing identity from an independent trusted source. Supply a workflow commit to bind the verification to that exact GitHub Actions claim. The root is a local Sigstore trusted root previously authenticated through TUF. [Sigstore verification](https://docs.sigstore.dev/cosign/verifying/verify/)

With the staged Syft assets and Linux amd64 Cosign 3.1.6 from the qualification above, run

```sh
ase verify-artifact \
  --artifact "$STAGE/syft_1.57.2_linux_amd64.tar.gz" \
  --checksum-manifest "$STAGE/syft_1.57.2_checksums.txt" \
  --bundle "$STAGE/syft_1.57.2_checksums.txt.sigstore.json" \
  --trusted-root "$TRUSTED_ROOT" --cosign "$COSIGN" \
  --cosign-sha256 318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6 \
  --certificate-issuer https://token.actions.githubusercontent.com \
  --certificate-identity https://github.com/anchore/syft/.github/workflows/release.yaml@refs/heads/main \
  --workflow-commit 1a72047fd46c72e0a12ee77e24b23d2316753d08
```

A.S.E. stages a digest-checked Cosign executable, the checksum manifest, bundle and trust root in a temporary directory. Cosign checks the publisher signature and requested certificate claims. A.S.E. requires exactly one checksum for the selected basename and hashes the local artifact, up to 1 GiB. The JSON receipt records the verified digest, signer policy and evidence hashes. This establishes integrity and publisher identity for the bytes read. Source-to-binary build provenance remains unknown without a separate verified build attestation.

On Linux, the command verified the archive SHA-256 `ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b` against the authenticated manifest. Separate runs rejected a changed artifact, altered manifest, different identity, different issuer, mismatched workflow commit and incorrect verifier pin. Each failed with a nonzero exit and no success receipt. To reproduce the artifact mismatch, give a disposable file with different bytes the same basename as the genuine archive and select that file in the command above.

## Verify SLSA build provenance

`ase verify-provenance` accepts a local artifact and one Sigstore v0.3 bundle containing a signed in-toto SLSA v1 statement. Cosign verifies the signature, issuer, certificate identity, predicate type and subject SHA-256. For the GitHub Actions workflow build type, A.S.E. checks the exact builder ID and workflow repository, then matches the workflow ref to one resolved dependency with the requested Git commit. A missing or ambiguous claim yields `unknown`; conflicting evidence yields `mismatch`. Both exit nonzero. The attestation describes the workflow source. A checkout selected inside a workflow and source-to-binary reproducibility require independent evidence. [SLSA provenance model](https://slsa.dev/spec/v1.0/provenance)

For the public GitHub CLI v2.106.1 Linux amd64 archive, obtain the binary archive and use GitHub CLI to download its SLSA bundle on a connected staging host. Select the individual SLSA bundle from the JSONL output as `provenance.json`. The verifier reads local files and the same Cosign pin and authenticated trusted root used above. [Release](https://github.com/cli/cli/releases/tag/v2.106.1) and [GitHub attestation download](https://cli.github.com/manual/gh_attestation_download)

```sh
gh attestation download gh_2.106.1_linux_amd64.tar.gz --repo cli/cli --predicate-type https://slsa.dev/provenance/v1
workflow=https://github.com/cli/cli/.github/workflows/deployment.yml@refs/heads/trunk
ase verify-provenance --artifact gh_2.106.1_linux_amd64.tar.gz --bundle provenance.json \
  --trusted-root "$TRUSTED_ROOT" --cosign "$COSIGN" \
  --cosign-sha256 318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6 \
  --certificate-identity "$workflow" --certificate-issuer https://token.actions.githubusercontent.com \
  --builder "$workflow" --source-repository https://github.com/cli/cli \
  --revision 9171e63e7e6028db976bd064d9f65ce62c93d2ff
```

The CLI verified the archive SHA-256 `1bbab1a7006c882dcfb729ea48dd592958b0a681b38da26692018f941955266d`. A different builder ID, workflow repository or revision produced a mismatch. The verifier rejected a changed archive, altered signed payload and different certificate identity. The workflow digest comes from the attested build definition and resolved dependency. [Attested build run](https://github.com/cli/cli/actions/runs/47232517994/attempts/1)
