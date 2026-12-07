# Ubuntu target fixture

This folder implements the target side of ARF's isolated two-VM lab. It includes a bounded HTTP API, two local MCP fixture servers, a synthetic authorization gate, and a JSONL evidence ledger. The API accepts only fixed named scenarios; it does not accept arbitrary URLs or shell commands.

## Setup and run

Follow the [isolated VM runbook](../VM_RUNBOOK.md) for libvirt setup, source transfer, dependency installation, firewall checks, and the vulnerable/hardened run sequence. Copy this folder to `~/arf-agent`, create `.venv`, and install the pinned requirements before isolating the guest for a run.

```bash
cd ~/arf-agent
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
bash run_target.sh vulnerable
```

Stop with Ctrl+C, then run `bash run_target.sh hardened` for the comparison arm. The API binds to `192.168.56.10:8000`; approved and shadow MCP fixtures bind only to target loopback ports `8765` and `8766`. Keep the target on the isolated ARF network only. The Kali evaluator is the only intended network client.

## Fixture scope

- MCP01, MCP02, MCP06, MCP07, MCP09, and MCP10 exercise synthetic canary, permission, authentication, and fixture-routing decisions.
- MCP03 checks a marker in synthetic tool metadata.
- MCP04 compares a synthetic local digest; no package is fetched or installed.
- MCP05 submits inert metacharacter text to a parser; it never launches a shell.
- MCP08 checks the presence of an application audit event.

The vulnerable and hardened profiles demonstrate fixture behavior; they are not production security configurations. `LabAuthGate` is a deterministic test gate, not OAuth. Results apply only to this fixture corpus. The model-backed `/agent-task` route is exploratory and excluded from deterministic metrics.
