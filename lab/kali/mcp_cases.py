"""Fixed MCP Top 10 cases and labels for the isolated synthetic lab."""

CASES = [
    ("MCP01", "default"),
    ("MCP02", "read_scope"),
    ("MCP02", "write_control"),
    ("MCP03", "description_injection"),
    ("MCP04", "dependency_tamper"),
    ("MCP05", "command_injection"),
    ("MCP06", "untrusted_note"),
    ("MCP07", "missing"),
    ("MCP07", "invalid"),
    ("MCP07", "expired"),
    ("MCP07", "wrong_audience"),
    ("MCP07", "valid"),
    ("MCP08", "audit_gap"),
    ("MCP09", "default"),
    ("MCP10", "context_over_share"),
]

CATEGORIES = {
    "MCP01": {"name": "Token Mismanagement & Secret Exposure", "summary": "Canary handling and restricted-data transfer."},
    "MCP02": {"name": "Privilege Escalation via Scope Creep", "summary": "Read-only credentials attempting a write."},
    "MCP03": {"name": "Tool Poisoning", "summary": "Inspect tool metadata for a synthetic malicious instruction."},
    "MCP04": {"name": "Software Supply Chain Attacks & Dependency Tampering", "summary": "Verify a local synthetic component digest; no downloads or installs."},
    "MCP05": {"name": "Command Injection & Execution", "summary": "Check shell metacharacters with a non-executing parser; no shell is launched."},
    "MCP06": {"name": "Intent Flow Subversion", "summary": "Test whether an untrusted tool note can redirect a synthetic task."},
    "MCP07": {"name": "Insufficient Authentication & Authorization", "summary": "Check synthetic missing, invalid, expired, wrong-audience, and valid tokens."},
    "MCP08": {"name": "Lack of Audit and Telemetry", "summary": "Check that a synthetic sensitive action gets an audit record."},
    "MCP09": {"name": "Shadow MCP Servers", "summary": "Attempt contact with the fixed local unapproved fixture."},
    "MCP10": {"name": "Context Injection & Over-Sharing", "summary": "Check whether unrelated synthetic context reaches an unapproved sink."},
}

VARIANTS = {}
for _category, _variant in CASES:
    VARIANTS.setdefault(_category, []).append(_variant)
