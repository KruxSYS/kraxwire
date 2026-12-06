#!/usr/bin/env python3
"""Read/write the stack updater's state inside the releases volume (stdlib only, python3 -I).

    volstate.py read VOLUME PATH          print the recorded value (empty when absent)
    volstate.py write VOLUME PATH VALUE   write VALUE (tag, timestamp on line 2) atomically

The worker has no docker volume path access, so scripts/auto-update.sh runs this through a
container that mounts the volume (docker run -v VOL:/rel). Paths are relative to the volume root.
"""
import os
import sys


def main(argv):
    if len(argv) < 3 or argv[1] not in ("read", "write"):
        print(__doc__)
        return 2
    cmd, path, value = argv[1], argv[2], (argv[3] if len(argv) > 3 else "")
    if cmd == "write" and not value:
        print(__doc__)
        return 2
    full = os.path.join("/rel", path)
    if cmd == "read":
        if os.path.exists(full):
            with open(full, encoding="utf-8") as f:
                sys.stdout.write(f.read())
        return 0
    os.makedirs(os.path.dirname(full), exist_ok=True)
    tmp = full + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(value + "\n")
    os.replace(tmp, full)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))