# Deployment-bound function evidence

A.S.E. records a function call for an exact deployed application, library release, advisory and observed invocation. Runtime collectors run outside the service, on trusted controlled inputs. The service never executes an application supplied through the API. Java continues to use its WALA bytecode model and signed method attribution. Its scoped negative has different semantics from an unobserved runtime call.

## Tested release pairs

| Ecosystem | Affected / patched release | Observed function | Retained provider |
| --- | --- | --- | --- |
| Go | gjson v1.6.5 / v1.6.6 | gjson.Get | Callgrind instruction costs in the executable's caller context |
| Cargo | shlex 1.2.0 / 1.3.0 | shlex::quote | Callgrind instruction costs in the executable's caller context |
| npm | lodash 4.17.20 / 4.17.21 | template at the version-specific script location | V8 sampled stack on JavaScript and TypeScript entrypoints |
| PyPI | idna 3.6 / 3.7 | idna.core:encode | CPython profile callback for code loaded from the exact wheel |
| Packagist | symfony/http-foundation 6.4.28 / 6.4.29 | Request::preparePathInfo | phpdbg breakpoint and synchronous backtrace |
| NuGet | Newtonsoft.Json 12.0.3 / 13.0.1 | JsonConvert.DeserializeObject(string) | Mono method events and verified net45 assembly identity |
| RubyGems | rack 2.2.8 / 2.2.8.1 | Rack::MediaType.type | MRI TracePoint for the installed gem verified against its archive |
| Maven | jackson-databind 2.22.1 / 2.22.2 | See the signed attribution and exact JVM descriptors | [Signed Java qualification](go-reachability.md#independent-java-attribution) |

Qualification covers the listed artifacts and analysis modes. Sampling can miss a call. Main-thread traces do not cover background work. Native symbol stripping and inlining can prevent resolution. Runtime evidence with an empty path stays unknown or unsupported. If an advisory provider reports an exact release as affected and the signed attribution identifies it as patched, the assessment preserves the receipt and reports an applicability conflict. The call on the patched release supplies no reachability promotion, and the provider finding remains available for review.

## Collect and verify

The private native archive includes the operator collectors under `qualification/`. Their language-specific tools run on the analysis host. The A.S.E. service itself only needs the standalone binary.

Run the collector on trusted deployment inputs in a disposable analysis environment. Use nonsecret arguments for the observed invocation. Target-authorized dashboard and API readers can see the signed command and function path. Retain the raw provider output and the analysis JSON alongside the exact application and library bytes. The external observer verifies the build, package ownership and provider result before signing. A.S.E. authenticates that observer's statement and checks its digests against the staged artifacts, raw report and selected inventory. A signature identifies the configured signer. Development review and publisher mappings are labelled separately. Treat a mapping signer as a publisher only with an independent publisher key pin.

| Runtime | Operator entry point | Input boundary |
| --- | --- | --- |
| Go / Cargo | `python3 qualification/runtime_native_collect.py --help` | Go module checksum and isolated byte-identical rebuild from the local proxy, or resolved Cargo archive contents and a byte-identical offline rebuild |
| JS / TS / PHP | `python3 qualification/runtime_npm_php_deployment.py --help` | Original npm or Composer distribution, installed files, application entrypoint and version-specific target |
| Python | `python3 -I -B qualification/runtime_python.py APP WHEEL MODULE:QUALNAME OUTPUT [ARG ...]` | Single trusted script and a pure Python wheel loaded with zipimport |
| Ruby | `ruby qualification/runtime_ruby.rb APP GEM 'Owner#method' OUTPUT [ARG ...]` | Installed matching pure Ruby gem with verified archive bytes; singleton methods use Owner.method |
| .NET | `python3 qualification/runtime_nuget.py collect --help` | Application, exact NuGet archive, managed assembly and qualified method |

For exact native rebuild and staging commands, see [native providers](native-function-providers.md). For original npm tarballs and the pinned Packagist release index, see [JS, TS and PHP providers](npm-php-runtime.md).

1. Import the CycloneDX deployment inventory with `ase import BOM --target ID --context deployed`. Its subject and selected dependency must each carry an exact package URL and one SHA-256. Retain the returned observation ID and inventory digest.
2. The trusted observer signs the UTF-8 bytes of a JSON object with schema `ase.function-observation.v1`. The statement contains `target`, `observation`, `inventory_sha256`, `source_repository`, `source_revision`, `application_purl` and the collector's `analysis` object. The source repository and revision identify the deployment input lineage. Record upstream dependency attribution separately.
3. The attribution authority signs a second document with schema `ase.advisory-function.v1`. Supply `advisory`, `advisory_reference`, `purl`, `library_sha256`, `symbol`, `release_role` (affected or patched) and `authority` (development_review or publisher). Use the exact artifact-specific symbol returned by the collector. Both schemes use detached 64-byte Ed25519 signatures.
4. Supply independently pinned verification keys to the operator CLI. Verify the persisted receipt using the deployed target and exact selector.

```sh
ase function-reachability record --target "$target" --observation "$observation" \
  --attestation observation.json --attestation-signature observation.sig --observer-key "$observer_key" \
  --mapping mapping.json --mapping-signature mapping.sig --publisher-key "$attribution_key" \
  --application "$app" --library "$library" --report "$raw_report"
ase function-reachability show --target "$target" --advisory "$advisory" --purl "$purl"
```

The authenticated endpoint is `GET /api/targets/{target}/function-reachability?advisory=…&purl=…`. The dashboard offers the same selector on the deployed inventory. A business-risk activation can select `function_reachability_evidence` by receipt ID, alongside the exact package, advisory, target and observation. Selection is atomic at write time. Switching to another observation hides the old receipt. Restoring the same observation restores its evidence. An affected-release observation can satisfy a reachable policy condition only after explicit receipt selection. A patched receipt cannot satisfy that condition.

## Reproduce the signed integration

```sh
python3 qualification/runtime_python_fixture.py /tmp/ase-function-fixture
cd /tmp/ase-function-fixture
python3 "$repo/qualification/function_reachability.py" "$repo/target/debug/ase" \
  app.py ase_fixture-1.0.0-py3-none-any.whl call/raw.json call/report.json --expect reachable
```

Run the same command with `unrelated/{raw,report}.json` and expected unknown, or `missing/{raw,report}.json` and expected unsupported. Pass a dedicated TLS database configuration with `--profile`. Set `ASE_FUNCTION_BROWSER=1` with Playwright and Chromium available for a real dashboard check. Set `ASE_FUNCTION_EVIDENCE_DIR` to retain both signed statements, verification keys, the raw provider report, the deployment input Git bundle and qualification results. Fixture keys serve only the controlled development run. The OSV risk replay uses a loopback service with deterministic labelled responses.

The original release replays are in `qualification/runtime_go_gjson.py`, `runtime_shlex_release.py`, `runtime_npm_php_releases.py`, `runtime_python_release.py`, `runtime_newtonsoft_release.py` and `runtime_ruby_release.rb`. Use the original release versions and digests specified by each program. The [comparison record](competitors.md#runtime-function-provider-comparisons) explains the measured outcomes.
