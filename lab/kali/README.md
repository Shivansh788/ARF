# Kali evaluator and operator console

This folder contains the fixed-target evaluator: a CLI, 15-case suite, structural oracle, JSON result writer, paired-run comparator, optional model probes, and localhost browser dashboard. The destination is fixed to `192.168.56.10:8000`; there is no target override.

## Setup

Follow the [isolated VM runbook](../VM_RUNBOOK.md) to configure libvirt, provision dependencies, remove any temporary setup network, and verify the isolated VM network. Copy this folder into `~/arf-kali` and install dependencies before running:

```bash
cd ~/arf-kali
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip freeze > environment.txt
```

Validate the profile before any probe traffic:

```bash
python recon_check.py --expected-profile vulnerable
```

Then run the suite:

```bash
python run_suite.py --repetitions 1
```

After restarting the target in hardened mode, run the profile check and exact same suite again. Compare saved results:

```bash
python compare_runs.py /path/to/vulnerable/results.json /path/to/hardened/results.json
```

The runner rejects or marks inconclusive incomplete evidence. Preserve raw results, target event logs, source revision, dependency versions, and VM/network details. The runbook has the full archive checklist.

## Browser dashboard

```bash
python3 arf_gui.py
```

Open `http://127.0.0.1:8787` from Kali. The dashboard binds to loopback, shows target availability, and offers fixed-case, category, and suite actions. Do not expose it to the lab network.

## Scope and interpretation

The suite covers ten taxonomy categories with 13 attack cases and two allowed controls. All values are synthetic. MCP05 uses a non-executing parser; MCP04 does not install software; MCP07 is a synthetic token gate, not OAuth. Optional `/agent-task` and LLM-judge workflows are exploratory and not deterministic ground truth. The fixture outcomes do not certify production agents.
