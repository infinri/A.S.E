# Measurement appendix

The before and after revisions refer to the production implementation in the [report](README.md). Nonblank source lines include comments. The file coverage register gives the exact production path set and LOC for both revisions.

## LOC by language

| language | Before | After | Delta |
| --- | --- | --- | --- |
| CSS | 106 | 106 | 0 |
| Docker ignore | 14 | 14 | 0 |
| Dockerfile | 18 | 18 | 0 |
| HTML | 70 | 70 | 0 |
| JSON | 21 | 21 | 0 |
| Java | 406 | 406 | 0 |
| JavaScript | 709 | 680 | -29 |
| PowerShell | 50 | 50 | 0 |
| Python | 1315 | 1312 | -3 |
| Ruby | 72 | 72 | 0 |
| Rust | 24097 | 23909 | -188 |
| SQL | 759 | 759 | 0 |
| SVG | 62 | 62 | 0 |
| TOML | 53 | 53 | 0 |
| TSV | 36 | 36 | 0 |
| XML | 13 | 13 | 0 |
| YAML | 592 | 592 | 0 |
| systemd | 48 | 48 | 0 |

## LOC by subsystem

| subsystem | Before | After | Delta |
| --- | --- | --- | --- |
| .github | 454 | 454 | 0 |
| bin | 129 | 129 | 0 |
| dashboard | 947 | 918 | -29 |
| data | 36 | 36 | 0 |
| integrations | 127 | 127 | 0 |
| migrations | 701 | 701 | 0 |
| packaging | 46 | 46 | 0 |
| providers | 406 | 406 | 0 |
| qualification | 1279 | 1276 | -3 |
| root | 135 | 135 | 0 |
| src/api | 1020 | 1014 | -6 |
| src/artifact | 256 | 256 | 0 |
| src/behavior | 152 | 142 | -10 |
| src/binary_identification | 286 | 286 | 0 |
| src/ci | 303 | 296 | -7 |
| src/cli | 1150 | 1140 | -10 |
| src/config | 205 | 199 | -6 |
| src/correlation | 258 | 259 | 1 |
| src/deployed_reachability | 131 | 134 | 3 |
| src/discovery | 419 | 419 | 0 |
| src/discovery_sources | 1254 | 1250 | -4 |
| src/doctor | 670 | 670 | 0 |
| src/enrollment | 164 | 164 | 0 |
| src/evaluation | 500 | 498 | -2 |
| src/evidence | 311 | 311 | 0 |
| src/function_reachability | 315 | 314 | -1 |
| src/graph | 301 | 301 | 0 |
| src/grype | 428 | 437 | 9 |
| src/grype_remediation | 408 | 407 | -1 |
| src/input | 156 | 163 | 7 |
| src/intelligence | 347 | 343 | -4 |
| src/inventory | 389 | 411 | 22 |
| src/inventory_policy | 275 | 275 | 0 |
| src/java_reachability | 688 | 679 | -9 |
| src/main | 77 | 77 | 0 |
| src/notify | 721 | 715 | -6 |
| src/onboarding | 378 | 378 | 0 |
| src/operator_gateway | 86 | 83 | -3 |
| src/osv | 621 | 627 | 6 |
| src/package_observations | 162 | 156 | -6 |
| src/priority | 120 | 120 | 0 |
| src/profile | 236 | 236 | 0 |
| src/profile_access | 29 | 29 | 0 |
| src/project_access | 139 | 139 | 0 |
| src/provider_install | 344 | 344 | 0 |
| src/provider_setup | 144 | 144 | 0 |
| src/providers | 56 | 40 | -16 |
| src/reachability | 133 | 133 | 0 |
| src/reachability_osv | 131 | 131 | 0 |
| src/reachability_semgrep | 260 | 260 | 0 |
| src/remediation | 218 | 218 | 0 |
| src/remediation_plan | 246 | 229 | -17 |
| src/renovate | 96 | 96 | 0 |
| src/risk_policy | 749 | 740 | -9 |
| src/runtime | 29 | 29 | 0 |
| src/scan | 180 | 180 | 0 |
| src/schedule | 407 | 407 | 0 |
| src/spdx | 341 | 341 | 0 |
| src/ssvc | 133 | 133 | 0 |
| src/store | 6665 | 6551 | -114 |
| src/ticket | 221 | 221 | 0 |
| src/ticket_sync | 736 | 736 | 0 |
| src/vex | 137 | 132 | -5 |

## Largest 30 production files

| Rank | Baseline production files | Size | Candidate production files | Size |
| --- | --- | --- | --- | --- |
| 1 | `src/api.rs` | 820 | `src/api.rs` | 814 |
| 2 | `src/risk_policy.rs` | 749 | `src/risk_policy.rs` | 740 |
| 3 | `dashboard/app.js` | 709 | `src/cli/dispatch.rs` | 696 |
| 4 | `src/cli/dispatch.rs` | 708 | `dashboard/app.js` | 680 |
| 5 | `src/java_reachability.rs` | 688 | `src/java_reachability.rs` | 679 |
| 6 | `src/store/package_behavior.rs` | 646 | `src/store/package_behavior.rs` | 644 |
| 7 | `src/osv.rs` | 621 | `src/osv.rs` | 627 |
| 8 | `src/store/schedule.rs` | 548 | `src/store/schedule.rs` | 537 |
| 9 | `src/discovery_sources.rs` | 528 | `src/discovery_sources.rs` | 524 |
| 10 | `src/evaluation.rs` | 500 | `src/evaluation.rs` | 498 |
| 11 | `src/store.rs` | 475 | `src/store.rs` | 489 |
| 12 | `src/store/remediation.rs` | 464 | `src/store/remediation.rs` | 459 |
| 13 | `src/cli.rs` | 442 | `src/cli.rs` | 444 |
| 14 | `src/ticket_sync/tracker.rs` | 431 | `src/grype.rs` | 437 |
| 15 | `src/grype.rs` | 428 | `src/ticket_sync/tracker.rs` | 431 |
| 16 | `src/discovery.rs` | 419 | `src/discovery.rs` | 419 |
| 17 | `src/grype_remediation.rs` | 408 | `src/inventory.rs` | 411 |
| 18 | `src/schedule.rs` | 407 | `src/store/notifications.rs` | 411 |
| 19 | `src/store/notifications.rs` | 407 | `src/grype_remediation.rs` | 407 |
| 20 | `providers/AseWala.java` | 406 | `src/schedule.rs` | 407 |
| 21 | `src/store/portable.rs` | 405 | `providers/AseWala.java` | 406 |
| 22 | `src/notify.rs` | 399 | `src/store/portable.rs` | 405 |
| 23 | `src/inventory.rs` | 389 | `src/notify.rs` | 393 |
| 24 | `src/onboarding.rs` | 378 | `src/onboarding.rs` | 378 |
| 25 | `src/intelligence.rs` | 347 | `src/provider_install.rs` | 344 |
| 26 | `src/provider_install.rs` | 344 | `src/intelligence.rs` | 343 |
| 27 | `src/spdx.rs` | 341 | `src/spdx.rs` | 341 |
| 28 | `src/doctor/operations.rs` | 332 | `src/doctor/operations.rs` | 332 |
| 29 | `src/discovery_sources/registry.rs` | 319 | `src/discovery_sources/registry.rs` | 319 |
| 30 | `src/function_reachability.rs` | 315 | `src/function_reachability.rs` | 314 |

## Largest 30 production functions

| Rank | Baseline production functions | Size | Candidate production functions | Size |
| --- | --- | --- | --- | --- |
| 1 | `src/risk_policy.rs` apply (line 424) | 211 | `src/risk_policy.rs` apply (line 419) | 207 |
| 2 | `src/graph.rs` analyze (line 124) | 189 | `src/graph.rs` analyze (line 124) | 189 |
| 3 | `src/cli/dispatch.rs` run_advisory (line 488) | 164 | `src/cli/dispatch.rs` run_advisory (line 527) | 164 |
| 4 | `src/discovery_sources.rs` catalog (line 385) | 164 | `src/discovery_sources.rs` catalog (line 381) | 164 |
| 5 | `src/evaluation.rs` evaluate (line 84) | 160 | `src/evaluation.rs` evaluate (line 84) | 160 |
| 6 | `dashboard/app.js` detail (line 219) | 160 | `dashboard/app.js` detail (line 220) | 154 |
| 7 | `providers/AseWala.java` main (line 270) | 153 | `providers/AseWala.java` main (line 270) | 153 |
| 8 | `src/api/access.rs` authorize (line 36) | 145 | `src/cli/dispatch.rs` run_with_database (line 376) | 150 |
| 9 | `src/inventory.rs` collect_component (line 189) | 131 | `src/api/access.rs` authorize (line 36) | 145 |
| 10 | `src/evaluation.rs` apply_deployment_policies (line 245) | 127 | `src/inventory.rs` collect_component (line 189) | 131 |
| 11 | `src/doctor/operations.rs` collect (line 224) | 125 | `src/evaluation.rs` apply_deployment_policies (line 245) | 127 |
| 12 | `src/java_reachability.rs` analyze (line 198) | 122 | `src/doctor/operations.rs` collect (line 224) | 125 |
| 13 | `src/api.rs` router (line 759) | 121 | `src/java_reachability.rs` analyze (line 198) | 122 |
| 14 | `src/onboarding.rs` initialize (line 115) | 121 | `src/api.rs` router (line 754) | 121 |
| 15 | `src/store/lifecycle.rs` record_evaluation (line 78) | 118 | `src/onboarding.rs` initialize (line 115) | 121 |
| 16 | `src/cli/dispatch.rs` run_with_config (line 259) | 116 | `src/store/lifecycle.rs` record_evaluation (line 78) | 118 |
| 17 | `src/notify/context.rs` findings_context (line 47) | 115 | `src/cli/dispatch.rs` run_with_config (line 259) | 116 |
| 18 | `src/osv.rs` fix_evidence (line 389) | 113 | `src/notify/context.rs` findings_context (line 47) | 115 |
| 19 | `src/store/portable.rs` transfer (line 310) | 113 | `src/osv.rs` fix_evidence (line 398) | 113 |
| 20 | `src/doctor/scan_health.rs` scan_health (line 72) | 112 | `src/store/portable.rs` transfer (line 310) | 113 |
| 21 | `src/cli/dispatch.rs` run_with_database (line 376) | 111 | `src/doctor/scan_health.rs` scan_health (line 72) | 112 |
| 22 | `src/java_reachability.rs` record_independent (line 457) | 111 | `src/java_reachability.rs` record_independent (line 451) | 111 |
| 23 | `src/discovery_sources/registry.rs` image_inventory (line 104) | 107 | `src/discovery_sources/registry.rs` image_inventory (line 104) | 107 |
| 24 | `src/risk_policy.rs` evaluate (line 258) | 107 | `src/risk_policy.rs` evaluate (line 253) | 107 |
| 25 | `src/onboarding.rs` work (line 287) | 105 | `src/onboarding.rs` work (line 287) | 105 |
| 26 | `src/discovery_sources/git.rs` inventory (line 47) | 103 | `src/discovery_sources/git.rs` inventory (line 47) | 103 |
| 27 | `src/evidence.rs` run (line 175) | 101 | `src/evidence.rs` run (line 175) | 101 |
| 28 | `src/java_reachability.rs` record (line 577) | 99 | `src/store/package_behavior.rs` assess (line 454) | 98 |
| 29 | `src/store/package_behavior.rs` assess (line 455) | 98 | `src/java_reachability.rs` record (line 571) | 95 |
| 30 | `src/behavior.rs` inspect (line 63) | 94 | `src/config.rs` parse (line 103) | 94 |

## Production line counts

Read each listed path as bytes from the indicated Git tree, split it into physical lines and count nonblank lines outside the following inclusive source ranges. The ranges represent Rust test-only attributes and mixed-purpose collector fixture functions. Whole test files, qualification-only programs, benchmark harnesses, generated files and supporting material are absent from the production path set. An absent baseline path contributes zero lines.

| File | Baseline excluded lines | Candidate excluded lines |
| --- | --- | --- |
| qualification/runtime_native_support.py | 13-25, 49-53, 107-115 | 14-26, 34-38, 91-99 |
| qualification/runtime_npm.py | 46-98, 101-107 | 46-98, 101-107 |
| qualification/runtime_npm_php.py | 9-14 | 10-15 |
| qualification/runtime_nuget.py | 150-188 | 151-189 |
| qualification/runtime_php.py | 44-88, 91-96 | 44-88, 91-96 |
| src/artifact.rs | 270-315 | 270-315 |
| src/ci.rs | 317-435 | 310-428 |
| src/correlation.rs | 285-514 | 286-515 |
| src/discovery.rs | 443-619 | 443-619 |
| src/discovery_sources/git/pack.rs | 79-105 | 79-105 |
| src/evaluation.rs | 522-598 | 520-596 |
| src/function_reachability.rs | 333-378 | 332-377 |
| src/graph.rs | 314-400 | 314-400 |
| src/grype.rs | 462-619 | 472-629 |
| src/grype_remediation.rs | 428-675 | 426-673 |
| src/input.rs | 176-185 | 184-193 |
| src/intelligence.rs | 374-527 | 370-523 |
| src/inventory.rs | 412-549 | 437-574 |
| src/inventory_policy.rs | 294-329 | 294-329 |
| src/java_reachability.rs | 720-805 | 710-795 |
| src/notify.rs | 427-587 | 421-581 |
| src/notify/context.rs | 226-339 | 226-339 |
| src/notify/email.rs | 123-290 | 123-290 |
| src/operator_gateway.rs | 96-129 | 94-127 |
| src/osv.rs | 667-993 | 676-1000 |
| src/package_observations.rs | 179-265 | 173-259 |
| src/priority.rs | 132-175 | 132-175 |
| src/provider_install.rs | 370-498 | 370-498 |
| src/reachability.rs | 144-193 | 144-193 |
| src/reachability_osv.rs | 145-203 | 145-203 |
| src/reachability_semgrep.rs | 282-415 | 282-415 |
| src/remediation.rs | 229-328 | 229-328 |
| src/remediation_plan.rs | 255-373 | 237-355 |
| src/risk_policy.rs | 781-951 | 772-942 |
| src/schedule.rs | 424-425 | 424-425 |
| src/spdx.rs | 361-537 | 361-537 |
| src/ssvc.rs | 142-175 | 142-175 |
| src/store.rs | 523-984 | 538-999 |
| src/store/advisory.rs | 323-507 | 338-522 |
| src/store/java_reachability.rs | 143-207 | 136-200 |
| src/store/lifecycle.rs | 248-925 | 248-925 |
| src/store/mysql/notifications.rs | 276-430 | 271-425 |
| src/store/mysql/remediation.rs | 143-166 | 112-135 |
| src/store/notifications.rs | 433-481, 483-530, 532-894 | 438-486, 488-535, 537-899 |
| src/store/package_behavior/outbox.rs | 248-330 | 248-330 |
| src/store/postgres/notifications.rs | 180-269 | 175-264 |
| src/store/postgres/remediation.rs | 130-143 | 99-112 |
| src/store/remediation.rs | 276-291, 503-801, 803-804, 806-816 | 273-288, 499-797, 799-800, 802-812 |
| src/store/schedule.rs | 27-32, 44-52, 187-203, 343-351, 579-589, 616-624, 648-939 | 27-32, 44-52, 206-222, 332-340, 568-578, 605-613, 637-928 |
| src/store/targets.rs | 5-14 | 5-14 |
| src/ticket.rs | 237-327 | 237-327 |
| src/ticket_sync.rs | 1-2 | 1-2 |
| src/vex.rs | 149-192 | 144-187 |

Functions are ranked by inclusive physical span. Rust uses tree-sitter function items, including parsable function declarations in macro bodies. The operational inventory uses Python AST and JavaScript, Java and Ruby tree-sitter nodes, alongside the PowerShell named function. Anonymous functions can have enclosing functions. The ranking does not expand a macro per database adapter.
