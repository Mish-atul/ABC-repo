"""Scan files Git would track for likely credentials. Prints locations, never values."""

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PATTERNS = {
    "private key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    "AWS key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "GitHub token": re.compile(r"\b(?:ghp|gho|ghs|github_pat)_\w{20,}"),
    "JWT": re.compile(r"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}"),
    "URL credential": re.compile(r"\w+://[^/\s:@\"']+:[^/\s:@\"'{}]{6,}@"),
    "AWS account ID": re.compile(r"(?i)account[_ -]?id\W{1,4}\d{12}\b"),
}
# These files hold fabricated secrets on purpose, to prove that redaction works.
ALLOWED = {"backend/tests/test_units.py"}
FORBIDDEN_NAMES = re.compile(r"(^|/)(\.env|.*\.(db|pem|key|p12|tfstate))$")


def main() -> None:
    listed = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard"], cwd=ROOT, capture_output=True, text=True, check=True
    )
    problems = []
    for name in listed.stdout.splitlines():
        if FORBIDDEN_NAMES.search(name):
            problems.append(f"{name}: file type must not be committed")
        path = ROOT / name
        if name in ALLOWED or not path.is_file() or path.stat().st_size > 2_000_000:
            continue
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except UnicodeDecodeError:
            continue
        for number, line in enumerate(lines, 1):
            problems += [f"{name}:{number}: {kind}" for kind, rule in PATTERNS.items() if rule.search(line)]
    if problems:
        sys.exit("Possible secrets:\n" + "\n".join(problems))
    print("Secret scan: no findings")


if __name__ == "__main__":
    main()
