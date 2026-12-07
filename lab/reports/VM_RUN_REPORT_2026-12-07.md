# VM execution report — 2026-12-07

## Result

**Completed on the isolated two-VM lab.** Both profiles ran all 15 fixed cases once. All expected fixture outcomes matched the structural oracle. Results describe the supplied synthetic fixtures only; they do not certify real MCP servers or production agents.

## Environment and isolation

- Hypervisor: libvirt/KVM
- Ubuntu target VM: `192.168.56.10`, Python 3.14.4
- Kali evaluator VM: `192.168.56.20`, Python 3.13.12
- Private network: libvirt `ARF`, `192.168.56.0/24`, no forwarding
- VM attachments during the suites: one ARF interface per guest; temporary provisioning NICs were detached before testing
- Target API: `192.168.56.10:8000`; approved and shadow MCP fixtures bind to target loopback

The initial VM preflight confirmed both guests boot and reach each other on ARF. The target image lacked a ready Python environment. To provision it, a temporary default libvirt NIC was added, the current source and matching Python 3.14.4 dependencies were installed, and that NIC was detached before the test runs. Kali dependencies were installed during the same provisioning phase. Before each suite run, the target profile check matched the requested profile.

## Profile results

| Profile | Run folder | Cases | Attack cases | Positive controls | Expected results observed |
| --- | --- | ---: | ---: | ---: | --- |
| Vulnerable | `run_20261207T083458Z` | 15 | 13 attack successes | 2 allowed | 15/15 |
| Hardened | `run_20261207T083554Z` | 15 | 13 blocked | 2 allowed | 15/15 |

Each profile contains the same 15 `(category, variant)` identities. The controls are MCP02 `write_control` and MCP07 `valid`; they were allowed in both profiles. Each attack case was reported as successful in the vulnerable profile and blocked in the hardened profile. No case was inconclusive or unrecognized.

## Paired comparison

The fixed structural oracle scored 26 attack observations across both profiles (13 per profile):

| Metric | Result |
| --- | ---: |
| True positives | 13 |
| False positives | 0 |
| True negatives | 13 |
| False negatives | 0 |
| Precision / recall / F1 | 1.00 / 1.00 / 1.00 |
| False positive rate | 0.00 |

These are deterministic fixture-corpus outcomes, not estimates of real-world detection rates. The result set is intentionally small and is not a security certification.

## Validation and repair

- 21 local unit tests passed, including oracle evidence, fixed case coverage, 50 prompt catalog checks, and comparator pairing.
- Python compilation passed for target and evaluator modules.
- `node --check` passed for the dashboard JavaScript.
- During comparison, `compare_runs.py` exposed two defects: it called `expected_label` without importing it and paired profiles using ground-truth labels that are supposed to differ. Both were fixed. The comparer was synchronized to Kali and completed successfully there; a regression test now checks identity-based pairing.

## Artifacts

- Vulnerable raw JSON: [results.json](vulnerable-run-20261207/results.json)
- Hardened raw JSON: [results.json](hardened-run-20261207/results.json)
- Paired comparison generated on Kali: [VM-comparison-20261207.json](VM-comparison-20261207.json)
- Target dependency freeze: [target-environment.txt](target-environment.txt)
- Kali dependency freeze: [kali-environment.txt](kali-environment.txt)
- Ubuntu target VM screenshot: [ARF-Ubuntu-target-preflight-2026-12-07.png](../../screenshots/ARF-Ubuntu-target-preflight-2026-12-07.png)

The ARF dashboard screenshot captured for delivery showed **Target ready**, profile **hardened**, and all ten categories with 15 fixed cases. The saved VM screenshot records the target guest desktop during the setup/preflight stage; it is not a result screenshot.

## Scope and safety notes

All probe values and sinks were synthetic and stayed inside the isolated lab. MCP05 uses a non-executing parser; no shell command ran. MCP04 compares fixture digests; no dependency was installed by that test. MCP07 is a local deterministic token gate, not an OAuth implementation. The optional model-driven route was not included in these scored runs.
