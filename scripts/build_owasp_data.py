"""Build src/zazil/data/owasp_mas.json from local checkouts of OWASP MASVS and MASTG.

The output holds only identifiers, short titles, control statements and links,
so Zazil can label findings without network access. That data comes from the
OWASP MAS project and is licensed CC BY-SA 4.0 (see the file's "source" block).

Usage (PowerShell):
    git clone --depth 1 https://github.com/OWASP/masvs.git ..\\masvs
    git clone --depth 1 https://github.com/OWASP/mastg.git ..\\mastg
    py -m pip install pyyaml
    py scripts\\build_owasp_data.py --masvs ..\\masvs --mastg ..\\mastg
"""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path
from typing import Any

import yaml

SITE = "https://mas.owasp.org"
OUT = Path(__file__).resolve().parent.parent / "src" / "zazil" / "data" / "owasp_mas.json"


def git_commit(repo: Path) -> str:
    try:
        return subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"], check=True, capture_output=True, text=True
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def front_matter(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    if not text.startswith("---"):
        return {}
    return yaml.safe_load(text.split("---", 2)[1]) or {}


def as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value]
    return [str(value)]


def load_masvs(masvs: Path) -> dict[str, Any]:
    data = yaml.safe_load((masvs / "OWASP_MASVS.yaml").read_text(encoding="utf-8"))
    controls: dict[str, Any] = {}
    for group in data["groups"]:
        for control in group["controls"]:
            controls[control["id"]] = {
                "group": group["id"],
                "group_title": group["title"],
                "statement": control["statement"],
                "url": f"{SITE}/MASVS/controls/{control['id']}/",
            }
    return controls


def load_tests(mastg: Path) -> dict[str, Any]:
    tests: dict[str, Any] = {}
    for folder, generation in (("tests", "v1"), ("tests-beta", "v2")):
        for path in sorted((mastg / folder).glob("*/*/MASTG-TEST-*.md")):
            meta = front_matter(path)
            test_id = meta.get("id") or path.stem
            platform, group = path.parent.parent.name, path.parent.name
            tests[test_id] = {
                "title": meta.get("title", ""),
                "platform": platform,
                "group": group,
                "generation": generation,
                "masvs": as_list(meta.get("masvs_v2_id")),
                "masvs_v1": as_list(meta.get("masvs_v1_id")),
                "status": meta.get("status", "current"),
                "covered_by": as_list(meta.get("covered_by")),
                "url": f"{SITE}/MASTG/tests/{platform}/{group}/{test_id}/",
            }
    # V2 tests do not name MASVS controls; inherit them from the v1 tests they replace.
    for test in tests.values():
        for successor in test["covered_by"]:
            if successor in tests and tests[successor]["generation"] == "v2":
                merged = set(tests[successor]["masvs"]) | set(test["masvs"])
                tests[successor]["masvs"] = sorted(merged)
    return dict(sorted(tests.items()))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--masvs", type=Path, required=True, help="Path to a checkout of OWASP/masvs")
    parser.add_argument("--mastg", type=Path, required=True, help="Path to a checkout of OWASP/mastg")
    parser.add_argument("--out", type=Path, default=OUT)
    args = parser.parse_args()

    payload = {
        "source": {
            "description": "Identifiers, titles and control statements from the OWASP MAS project.",
            "license": "CC BY-SA 4.0 (https://creativecommons.org/licenses/by-sa/4.0/)",
            "masvs": {"repo": "https://github.com/OWASP/masvs", "commit": git_commit(args.masvs)},
            "mastg": {"repo": "https://github.com/OWASP/mastg", "commit": git_commit(args.mastg)},
        },
        "masvs": load_masvs(args.masvs),
        "mastg_tests": load_tests(args.mastg),
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"Wrote {args.out} ({len(payload['masvs'])} controls, {len(payload['mastg_tests'])} tests)")


if __name__ == "__main__":
    main()
