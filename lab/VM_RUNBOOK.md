# ARF isolated VM runbook

This runbook provisions and runs the deterministic synthetic suite on an Ubuntu target and Kali evaluator using libvirt/KVM. Keep both guests on the isolated `ARF` network and remove any second NIC before testing. Do not use bridged networking.

## 1. Isolated host network

Define a libvirt network named `ARF` on `192.168.56.0/24` with **no `<forward>` element** and DHCP reservations for target `.10` and evaluator `.20`. A network with no forwarding has no NAT egress. Confirm network XML, leases, and guest NICs:

```bash
virsh net-dumpxml ARF
virsh net-dhcp-leases ARF
virsh domiflist AI_Agent
virsh domiflist Kali
```

Attach only the ARF NIC to each VM for the experiment. The approved and shadow MCP fixtures bind to target loopback, not the lab interface.

## 2. Provision source and dependencies

Provision Python, `python3-venv`, `python3-pip`, and project dependencies before the experiment. A temporary setup network may be used during provisioning, but do not send test traffic then. Remove the setup NIC and confirm only the ARF interface remains before testing. Record versions:

```bash
python3 --version
python3 -m pip freeze > environment.txt
```

Copy `lab/ai_agent/` to `~/arf-agent/` on Ubuntu and `lab/kali/` to `~/arf-kali/` on Kali. In each folder:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip freeze > environment.txt
```

Preserve the environment files and VM snapshots with the results. Do not install packages during a run.

## 3. Start and verify the target

On Ubuntu:

```bash
cd ~/arf-agent
bash run_target.sh vulnerable
```

The API binds to `192.168.56.10:8000`; MCP fixture servers bind to `127.0.0.1:8765` and `127.0.0.1:8766`. In another Kali terminal, validate the target and profile before any case traffic:

```bash
cd ~/arf-kali
. .venv/bin/activate
python recon_check.py --expected-profile vulnerable
```

If preflight fails, do not run the suite. Check target logs under `~/arf-agent/logs/`, addresses, and firewall. The runner has a fixed-target guard and does not accept a target override.

## 4. Run both profiles

With the vulnerable profile active and the Kali virtual environment enabled:

```bash
python run_suite.py --repetitions 1
```

Use `--repetitions 3` for three runs; the runner accepts 1–20. It stops and does not score missing case identity, profile inconsistency, incomplete evidence, or unexpected fixture outcomes.

Stop the target with Ctrl+C, then start the hardened profile:

```bash
bash run_target.sh hardened
```

Repeat the Kali preflight with `--expected-profile hardened` and run the same suite with the same repetition count. Preserve both `reports/run_*/results.json` files. Compare them:

```bash
python compare_runs.py /path/to/vulnerable/results.json /path/to/hardened/results.json
```

The dashboard is local to the evaluator:

```bash
python3 arf_gui.py
```

Open `http://127.0.0.1:8787` from Kali. Do not expose it to another interface.

## 5. Archive evidence

Keep the two result files, comparison output, target JSONL evidence and service logs, source revision, dependency freezes, VM/snapshot identifiers, network XML, date/time, and screenshots together. Preserve failed preflights and inconclusive runs as such; do not present them as scored results. The JSON includes raw fixture events, profile, case identity, structural outcome, rationale, and repetition.

## 6. Scope

All probes target the fixed local fixture and use synthetic values. MCP05 never launches a shell; MCP04 never downloads or installs a component. The token gate is not OAuth. Results apply only to these synthetic fixtures and do not certify real MCP servers or production agents.
