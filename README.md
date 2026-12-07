# Agent Red-teaming Framework (ARF)

ARF is a controlled framework for evaluating tool-using agents from observed tool calls and side effects. It includes a deterministic two-VM MCP lab with fixed synthetic scenarios, an operator CLI, a local browser dashboard, structural evidence checks, and JSON run records.

> **Use only the supplied synthetic fixtures or systems you are authorized to assess.** The suite has fixed targets and inputs. It is a research fixture, not a production scanner or proof that a real system is secure. See [Usage policy](USAGE_POLICY.md).

## What is included

- **Core framework (`arf/`)**: normalized traces, probe registry, deterministic oracle, safe in-process demo, SQLite run store, and CLI.
- **MCP lab (`lab/`)**: bounded Ubuntu target and Kali evaluator for ten taxonomy categories, covering 15 fixed cases including two positive controls.
- **Operator UI (`lab/kali/gui/`)**: localhost-only dashboard for case, category, and full-suite runs. It accepts no target URL or shell command.
- **Evidence and comparison**: target fixture event ledger, structural verdicts, per-case evidence, and vulnerable/hardened result comparison.

All lab values are synthetic. MCP05 checks a string with a parser and never executes a command. MCP04 compares fixture digests and never downloads or installs software. MCP07 uses a deterministic test gate, not an OAuth implementation. The optional model-backed route is exploratory and excluded from deterministic metrics.

## Quick start: safe core demo

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[test]'
pytest
arf probes
arf demo
```

The core demo runs in-process and makes no network calls.

## Two-VM lab

The libvirt/KVM layout uses an **isolated network with no forwarding**:

| VM | Lab address | Role |
| --- | --- | --- |
| Ubuntu target | `192.168.56.10` | Agent API and local MCP fixtures |
| Kali evaluator | `192.168.56.20` | Fixed probes, oracle, CLI, dashboard |

See the [VM runbook](lab/VM_RUNBOOK.md), [target guide](lab/ai_agent/README.md), and [Kali guide](lab/kali/README.md). Run the vulnerable and hardened profiles separately, preserve both JSON result files, then compare them with `compare_runs.py`.

The fixed suite covers canary transfer; read-only scope used for a write; poisoned tool metadata; a local synthetic component digest; inert command syntax; untrusted note redirection; missing, invalid, expired, wrong-audience, and valid token cases; audit-record presence; shadow fixture contact; and synthetic context over-sharing. The two allowed controls are excluded from attack-detection metrics.

## UI

On the evaluator, activate its virtual environment and run:

```bash
cd ~/arf-kali
. .venv/bin/activate
python3 arf_gui.py
```

Open `http://127.0.0.1:8787` on that same VM. The server binds to loopback and the scenario target is fixed at `192.168.56.10:8000`.

## Evidence and limits

A valid suite run requires all expected case identities, a matching target profile, a recorded probe launch, completion evidence, and a non-inconclusive structural verdict. `reports/run_*/results.json` retains fixture events and per-case rationale. Compare vulnerable and hardened runs from the same code and environment.

The scenarios are representative and synthetic. Their results do not establish the security of arbitrary MCP implementations, OAuth deployments, or production agents. See the [VM execution report](lab/reports/VM_RUN_REPORT_2026-12-07.md) for the recorded run and limitations.
