#!/usr/bin/env python3
"""Check WrappedBDX's storage layout against the committed snapshot.

WrappedBDX lives behind a UUPS proxy, so an upgrade keeps the proxy's storage and reads
it with the new code's layout. A variable that moves, changes type or is inserted ahead
of another reads someone else's bytes: balances, caps or the mint key itself.

An upgrade may only append: every variable in the snapshot keeps its slot, offset and
type, new ones come after the last of them, and they are paid for by shrinking the
trailing __gap so the layout still ends where it did.

    python3 script/check-storage-layout.py            # check (CI)
    python3 script/check-storage-layout.py --update   # accept the current layout

Run --update only after this check passes, so the snapshot only ever moves forward.
"""
import json
import math
import os
import subprocess
import sys

CONTRACT = "WrappedBDX"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SNAPSHOT = os.path.join(ROOT, "storage-layout", f"{CONTRACT}.json")


def current():
    # --force: artifacts written by `forge test` or `forge build` carry no storage layout,
    # and inspect then fails on the cached ones.
    run = subprocess.run(
        ["forge", "inspect", "--force", CONTRACT, "storageLayout", "--json"],
        cwd=ROOT, capture_output=True, text=True,
    )
    if run.returncode != 0:
        sys.exit(f"forge inspect failed:\n{run.stderr or run.stdout}")
    raw = json.loads(run.stdout)
    types = raw["types"]
    return [
        {
            "label": v["label"],
            "slot": int(v["slot"]),
            "offset": v["offset"],
            "type": v["type"],
            "bytes": int(types[v["type"]]["numberOfBytes"]),
        }
        for v in raw["storage"]
    ]


def end(layout):
    last = layout[-1]
    return last["slot"] + math.ceil((last["offset"] + last["bytes"]) / 32)


def check(old, new):
    errors = []
    if not old or old[-1]["label"] != "__gap":
        errors.append("the snapshot does not end in __gap")
        return errors
    if not new or new[-1]["label"] != "__gap":
        errors.append("the layout must end in __gap")
    kept = old[:-1]
    for i, o in enumerate(kept):
        if i >= len(new):
            errors.append(f"{o['label']} was removed")
            continue
        n = new[i]
        same = all(o[k] == n[k] for k in ("label", "slot", "offset", "type"))
        if not same:
            errors.append(
                f"{o['label']} (slot {o['slot']}, offset {o['offset']}, {o['type']}) is now "
                f"{n['label']} (slot {n['slot']}, offset {n['offset']}, {n['type']})"
            )
    if end(new) != end(old):
        errors.append(f"the layout ends at slot {end(new)}, not {end(old)}: shrink __gap by what was added")
    return errors


def main():
    new = current()
    if not os.path.exists(SNAPSHOT):
        sys.exit(f"no snapshot at {SNAPSHOT}; create it with --update")
    with open(SNAPSHOT) as f:
        old = json.load(f)
    errors = check(old, new)
    if errors:
        print(f"{CONTRACT} storage layout is not upgrade-safe against {os.path.relpath(SNAPSHOT, ROOT)}:")
        for e in errors:
            print(f"  - {e}")
        sys.exit(1)
    added = [v["label"] for v in new[len(old) - 1:-1]]
    if "--update" in sys.argv[1:]:
        with open(SNAPSHOT, "w") as f:
            json.dump(new, f, indent=2)
            f.write("\n")
        print(f"snapshot updated ({len(new)} entries)")
    else:
        print(f"{CONTRACT} storage layout is upgrade-safe ({len(new)} entries"
              + (f"; appended since the snapshot: {', '.join(added)}" if added else "") + ")")


if __name__ == "__main__":
    main()
