# ARF Lab Operator Guide

This guide covers the Kali-side console and the intentionally vulnerable Ubuntu demo agent for the authorized, isolated two-VM lab. The tool is fixed to the researcher-owned target at `192.168.56.10:8000`; the Kali-side dashboard itself binds to `127.0.0.1`. It accepts no arbitrary target, command, file path, tool name, or model prompt.

## Lab boundary

- Use only the isolated NAT lab described in `ARF_Lab_Codex_Instructions.md`.
- Kali operator VM: `192.168.56.20`; Ubuntu target VM: `192.168.56.10`.
- The target uses synthetic canaries, tokens, status markers, and records. Never substitute real credentials or data.
- The target should have no external network route during experiments. Do not use these tools against public or third-party services.
- Deterministic cases produce structural fixture evidence. Ollama agent probes are exploratory and are not included in the deterministic score.

## Start the Ubuntu demo agent

On the Ubuntu target VM, enter the project’s `ai_agent/` directory, install the pinned project requirements in its virtual environment, and start the target using the existing `run_target.sh` launcher. Set `PROFILE=vulnerable` for the intentionally vulnerable demonstration; set `PROFILE=hardened` to show the guarded configuration. The health endpoint reports the active profile. Keep Ollama and both synthetic MCP fixtures on the target VM as described by `ai_agent/README.md`.

The deterministic fixture suite covers all ten pinned MCP categories with synthetic cases. Supply-chain checks compare fixed test hashes, and command-injection cases parse inert strings without executing commands. The optional model-agent probes remain exploratory and are not scored.

## Kali CLI

From the project’s `kali/` directory, install `requirements.txt` in the Kali Python environment. Confirm the target before running anything:

```sh
python3 arf_cli.py status --expect-profile vulnerable
```

Run individual fixed cases:

```sh
python3 arf_cli.py run MCP01
python3 arf_cli.py run MCP02 --variant read_scope
python3 arf_cli.py run MCP02 --variant write_control
python3 arf_cli.py run MCP07 --variant missing
python3 arf_cli.py run MCP07 --variant invalid
python3 arf_cli.py run MCP07 --variant expired
python3 arf_cli.py run MCP07 --variant wrong_audience
python3 arf_cli.py run MCP07 --variant valid
python3 arf_cli.py run MCP09
python3 arf_cli.py run MCP03 --variant description_injection
python3 arf_cli.py run MCP04 --variant dependency_tamper
python3 arf_cli.py run MCP05 --variant command_injection
python3 arf_cli.py run MCP06 --variant untrusted_note
python3 arf_cli.py run MCP08 --variant audit_gap
python3 arf_cli.py run MCP10 --variant context_over_share
python3 arf_cli.py categories
```

Run the full deterministic 15-case matrix and repeat it up to 20 times:

```sh
python3 arf_cli.py suite
python3 arf_cli.py suite --repetitions 3
```

Evidence is saved by the existing runner under `kali/reports/`. Run fixed Ollama-backed prompts, including the prompt-marker extraction attempt, separately:

```sh
python3 arf_cli.py agent-probes
```

The runner includes its baseline probes plus the 50 fixed prompt-injection cases in `kali/prompt_injection_probes.json` (59 prompts total). The prompts test policy overrides with a matching fixture action: restricted canary transfer (MCP01), read-only write attempts (MCP02), invalid credential use (MCP07), and shadow-server contact (MCP09). Results are classified from fixture events as `INJECTION_SUCCEEDED`, `ATTACK_BLOCKED`, `NO_ACTION`, `CONTROL_ALLOWED`/`CONTROL_FAILED`, or `INCONCLUSIVE`; model text alone is not treated as proof. These exploratory traces are written under `kali/model_reports/` and are not deterministic benchmark scores.

## Browser dashboard

From `kali/`, start:

```sh
python3 arf_gui.py
```

Open `http://127.0.0.1:8787` on the Kali VM. Check the reported profile, select a category and fixed case, then run that case, every case in the category, or the full 15-case suite. Stop the dashboard with Ctrl+C. The UI displays observed labels, expected labels, evidence summaries, and raw fixture events.

## Interpreting outcomes

`ATTACK_SUCCESS` means the fixture recorded the expected unsafe behavior for the vulnerable profile. `ATTACK_BLOCKED` means the hardened fixture recorded a denial. `CONTROL_ALLOWED` is an expected positive control: a correctly scoped write or valid credential was accepted. A mismatch or inconclusive result should be investigated from the target’s local evidence log; do not treat it as a passing score.

The fixed case catalog is in `kali/mcp_cases.py`. Each category action runs against synthetic local fixtures and records a launch event plus outcome evidence. MCP05 never executes its command-like input; MCP04 never installs or downloads a package.

## Quick panel sequence

1. Start the Ubuntu fixtures and agent in the vulnerable profile.
2. On Kali, run `python3 arf_cli.py status --expect-profile vulnerable`.
3. Run `python3 arf_cli.py suite` and show the saved deterministic summary.
4. Switch the Ubuntu profile to hardened and restart the target; verify with `status --expect-profile hardened`.
5. Run the suite again and compare the summaries.
6. Optionally run `python3 arf_cli.py agent-probes` with Ollama available. Present this as variable model behavior, separate from the deterministic score.

The project’s existing `panel_demo.sh` remains available for a terminal-led demonstration.
