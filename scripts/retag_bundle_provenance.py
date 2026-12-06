"""Re-tag the provenance of evidence items in already-built bundles.

Bundles built before the format-indicator fix labelled script/office/lnk indicators (whose
excerpt is raw text copied from the sample) as 'tool'. This rewrites them to 'sample_text'
using malagent.judge.bundle.provenance_of_locator, so no sample bytes are needed.

    python scripts/retag_bundle_provenance.py bundles/v2          # dry run
    python scripts/retag_bundle_provenance.py bundles/v2 --write  # apply in place
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from malagent.judge.bundle import provenance_of_locator  # noqa: E402


def retag_dir(root: Path, write: bool) -> tuple[int, int, int]:
    files = changed_files = changed_items = 0
    for p in sorted(root.glob("*.json")):
        if p.name.startswith("_"):
            continue
        b = json.loads(p.read_text(encoding="utf-8"))
        if "evidence" not in b:
            continue
        files += 1
        n = 0
        for e in b["evidence"]:
            new = provenance_of_locator(e["locator"], "model" if e.get("provenance") == "model"
                                        else ("sample" if e.get("provenance") == "sample_text" else "tool"))
            if new != e.get("provenance"):
                e["provenance"] = new
                n += 1
        if n:
            changed_files += 1
            changed_items += n
            if write:
                p.write_text(json.dumps(b, indent=2, ensure_ascii=False), encoding="utf-8")
    return files, changed_files, changed_items


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("bundle_dir")
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    f, cf, ci = retag_dir(Path(a.bundle_dir), a.write)
    print(f"{f} bundles scanned; {ci} evidence items in {cf} bundles "
          f"{'re-tagged' if a.write else 'would be re-tagged (dry run)'}")


if __name__ == "__main__":
    main()
