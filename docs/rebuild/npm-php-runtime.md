# Runtime function evidence for npm and Composer

The deployment observer executes one trusted, staged application script and compares the installed dependency's files with an original registry archive before and after collection. The shared importer binds the observer's signed statement and a separately signed advisory mapping to a selected deployed inventory. Use a controlled runner with the same application script and dependency artifact as the selected deployment.

Node's V8 CPU profiler provides a synchronous calling-context tree. The collector follows parents from actual samples and requires both the exact application function and the exact dependency function in one chain. The match includes script URL, function name and one-based source line and column. Supported source formats include JavaScript and Node-native erasable TypeScript. Bundler source maps, asynchronous parentage, worker stacks and unexecuted paths are outside this scope. An unsampled function remains unknown.

PHP's phpdbg provider sets a named method-entry breakpoint. The observer verifies the compiled script, exact installed file at the breakpoint, matching method at frame zero, and application main frame in the backtrace. It handles the static and instance method spellings in phpdbg's transcript. The tested path uses PHP userland class methods with zero arguments. Native extensions and non-script archive members are outside the current scope. An ordinary run that never hits the breakpoint remains unknown.

## Collect on a staged development deployment

The arguments below are an application script, its original library archive, the matching installed library directory, the archive-relative target source file and an empty directory for the observation. For npm, the final two flags identify function origins in V8's script coordinates. For PHP, the flag identifies the class and method. The application and package paths remain available to the application during this trusted execution.

```sh
python3 rust/qualification/runtime_npm_php_deployment.py npm \
  /stage/app.ts /archives/lodash-4.17.20.tgz /stage/node_modules/lodash \
  lodash.js /evidence/npm-observation \
  --entry-function main:2:14 --function template:14796:22

python3 rust/qualification/runtime_npm_php_deployment.py composer \
  /stage/app.php /archives/http-foundation-6.4.28.zip /stage/vendor/symfony/http-foundation \
  Request.php /evidence/composer-observation \
  --method 'Symfony\Component\HttpFoundation\Request::preparePathInfo' \
  --installed-json /stage/vendor/composer/installed.json \
  --release-index rust/qualification/runtime_php_release_index.json \
  --release-index-sha256 fe3b0e4eb579feaf90d309457b7d37397076d6e13b40758b3fc432151f470d6c
```

Both observers reject extra installed files and links. The Composer observer matches the selected package, version, original archive SHA-256, ZIP commit and installed distribution URL and commit against a separately pinned review of Packagist release metadata. The recorded scope includes the release index digest. For another Composer distribution, prepare an independent version and artifact index from trusted registry metadata and original release downloads, then provide its expected digest. ZIP distributions without a full Git commit comment are outside this collector's scope.

The published-release comparison also executes each unchanged input directly. V8 precise code coverage counts entries in the selected lodash file and function. A separate phpdbg invocation tests the first method breakpoint against the exact Symfony file. The helper saves these direct results and timings beside the normalized profile.

Each observation retains the raw profiler or debugger output and normalized analysis. The Symfony case also retains the debugger commands. To record an observation against an existing deployed target, pass the exact application and archive, raw report, separately signed mapping and signed observation to `ase function-reachability record`. The observer and mapping authority public keys are pinned independently. Treat raw profiler and debugger output as private development evidence.

## Published release comparison

| Distribution | Affected | Patched | Ordinary input and measured function |
| --- | --- | --- | --- |
| lodash | 4.17.20 | 4.17.21 | JavaScript and TypeScript entry functions render a fixed greeting through lodash's template function. [Advisory and upstream change](https://github.com/advisories/GHSA-35jh-r3h4-6jhm) |
| symfony/http-foundation | 6.4.28 | 6.4.29 | A PHP script creates an ordinary request for `/products` and reads its path through `Request::getPathInfo`. phpdbg observes the call to `Request::preparePathInfo`. [Symfony advisory](https://github.com/symfony/symfony/security/advisories/GHSA-3rg7-wf37-54rm) |

Fetch the original [lodash 4.17.20 tarball](https://registry.npmjs.org/lodash/-/lodash-4.17.20.tgz) and [lodash 4.17.21 tarball](https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz). Packagist's distribution references identify the [Symfony 6.4.28 ZIP](https://api.github.com/repos/symfony/http-foundation/zipball/1ba1d5fe6465b0fa39c8627ba552b2c29301aa81) and [Symfony 6.4.29 ZIP](https://api.github.com/repos/symfony/http-foundation/zipball/b03d11e015552a315714c127d8d1e0f9e970ec88). The release helper checks the archive digest pinned during qualification. The Node observer ran on Node 22.22.3 and PHP on phpdbg 8.5.5.

Install each package in its own disposable project. For npm, use `npm install --offline --ignore-scripts --no-audit --no-fund /archives/lodash-VERSION.tgz` from the project directory. For Composer, require exactly the selected release, then run `composer --no-interaction --no-plugins --no-scripts install --no-dev`. The PHP replay used deprecation-contracts 3.8.1 and both polyfill-mbstring and polyfill-php83 1.44.1.

Run the helper once per release. A new output directory holds ordinary and unrelated scripts and direct results. Supply `--ase` to exercise the signed CLI, risk policy, rollback and authenticated API on a disposable SQLite database. Each additional `--profile` adds a disposable server database. Set `ASE_FUNCTION_BROWSER=1` for Chromium; the Node runtime needs Playwright and the separate `ASE_CHROMIUM` executable override is optional. Set `ASE_FUNCTION_EVIDENCE_DIR` to a private directory to retain signed records, deployment inputs and provider results.

```sh
python3 rust/qualification/runtime_npm_php_releases.py 4.17.20 \
  /archives/lodash-4.17.20.tgz /stage/npm-4.17.20/node_modules/lodash \
  /evidence/lodash-4.17.20 --ase target/debug/ase

python3 rust/qualification/runtime_npm_php_releases.py 6.4.28 \
  /archives/http-foundation-6.4.28.zip /stage/php-6.4.28/vendor/symfony/http-foundation \
  /evidence/symfony-6.4.28 --ase target/debug/ase
```

The December 12, 2026 development run retained 48 signed original-release receipts. SQLite, PostgreSQL, MySQL and MariaDB each passed twelve comparisons. For each release, V8 and phpdbg reported the mapped function on the ordinary calling input. The unrelated JS/TS scripts called `lodash.add`; the unrelated PHP scripts loaded Composer without constructing a request. All returned unknown. The independent V8 coverage arm counted 15,000 calls in each calling program and zero in the unrelated programs. The direct phpdbg arm hit the mapped breakpoint in both calling programs and in neither unrelated program. The integrated result preserved each observed provider path and retained unknown for unrelated inputs. The deterministic local OSV fixture exercised the risk decision separately. Only affected, positively observed functions activated the reviewed reachable rule. The patched method remained callable. An operator and a target-scoped reviewer could retrieve the signed receipt, a reviewer outside the target grant was denied, and Chromium rendered the receipt on each engine.

The advisory labels come from the named public records. Controlled development keys signed the deployment inputs and method mapping. These tests establish the observed path for the staged input, package and release role within this boundary. Independent specialist and production acceptance retain their own evidence requirements.
