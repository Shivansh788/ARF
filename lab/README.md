# ARF lab

The lab contains the bounded Ubuntu target, Kali evaluator, local-only dashboard, fixed synthetic scenarios, structural oracle, and run evidence. Use the [isolated VM runbook](VM_RUNBOOK.md) for setup and the exact run sequence.

- [Target fixture guide](ai_agent/README.md)
- [Kali operator guide](kali/README.md)
- [Attack tool guide](ATTACK_TOOL_GUIDE.md)
- [Panel demonstration](PANEL_DEMO.md)
- [VM execution report](reports/VM_RUN_REPORT_2026-12-07.md)

The fixed suite has 15 cases over ten MCP categories, including two positive controls. Values and sinks are synthetic. MCP05 does not execute commands; MCP04 does not install software; MCP07 is not an OAuth implementation. Optional model probes are exploratory and excluded from deterministic metrics.
