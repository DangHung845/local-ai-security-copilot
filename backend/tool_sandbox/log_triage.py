"""Fixed-pattern triage for stdin-supplied security logs; no filesystem/network access."""
import json
import re
import sys


MAX_CHARS = 12000
text = sys.stdin.read(MAX_CHARS + 1)
if len(text) > MAX_CHARS:
    print(json.dumps({"status": "failed", "error": f"input exceeds {MAX_CHARS} characters"}))
    raise SystemExit(2)

rules = {
    "failed_authentication": re.compile(
        r"failed password|authentication failure|invalid user|login failed|failed login", re.I
    ),
    "successful_authentication": re.compile(
        r"accepted (?:password|publickey)|authentication success|login successful|session opened", re.I
    ),
    "privilege_escalation_or_sudo": re.compile(
        r"sudo:.*(?:authentication failure|incorrect password|not in sudoers)|"
        r"\b(privilege escalation|su: authentication failure)\b", re.I
    ),
    "firewall_deny": re.compile(r"\b(?:DROP|BLOCK|DENY)\b|\baction=(?:drop|deny)\b", re.I),
    "critical_errors": re.compile(r"\b(?:ERROR|CRITICAL|FATAL|PANIC)\b", re.I),
}
lines = text.splitlines()
counts = {name: sum(bool(rx.search(line)) for line in lines) for name, rx in rules.items()}
source_counts = {}
source_pattern = re.compile(r"\b(?:SRC=|from\s+)(\d{1,3}(?:\.\d{1,3}){3})\b", re.I)
for line in lines:
    if rules["failed_authentication"].search(line) or rules["firewall_deny"].search(line):
        for source in source_pattern.findall(line):
            source_counts[source] = source_counts.get(source, 0) + 1

print(json.dumps({
    "status": "completed",
    "lines_analyzed": len(lines),
    "observations": [
        {"signal": name, "matching_lines": count}
        for name, count in counts.items() if count
    ],
    "frequent_sources": sorted(source_counts.items(), key=lambda pair: pair[1], reverse=True)[:10],
    "method": "fixed-pattern triage; findings require analyst validation",
}))
