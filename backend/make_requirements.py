"""Derive requirements.txt (runtime only) from requirements.lock and pyproject.toml. Run inside the virtual env."""

import re
import tomllib
from importlib.metadata import requires, version
from pathlib import Path

HERE = Path(__file__).parent
project = tomllib.loads((HERE / "pyproject.toml").read_text())["project"]
todo = [re.split(r"[=<>]", d)[0] for d in project["dependencies"]]
found: dict[str, str] = {}
while todo:
    raw = todo.pop()
    name, _, extra = raw.partition("[")
    key = re.sub(r"[-_.]+", "-", name).lower()
    if key in found and not extra:
        continue
    found[key] = version(name)
    for line in requires(name) or []:
        spec, _, marker = line.partition(";")
        wanted = not marker or ("extra" in marker and extra and extra.rstrip("]") in marker)
        if "extra" not in marker and re.search(r"python_version|platform|implementation|sys_platform", marker):
            wanted = "win32" not in marker and "Windows" not in marker
        if wanted:
            child = re.match(r"[\w.-]+", spec.strip())
            try:
                version(child.group())
                todo.append(child.group())
            except Exception:  # noqa: BLE001, S112 - not installed on this platform, so not needed
                continue
(HERE / "requirements.txt").write_text("".join(f"{k}=={v}\n" for k, v in sorted(found.items())), newline="\n")
