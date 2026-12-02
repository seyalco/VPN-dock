"""Run sing-box as VPN Dock's built-in WireGuard proxy inside the private namespace."""

import os
import sys


def main() -> int:
    if len(sys.argv) != 3:
        sys.stderr.write("Usage: wg_runner.py SING_BOX_PATH CONFIG_JSON\n")
        return 2
    sing_box_path, config_path = sys.argv[1], sys.argv[2]
    print("Starting built-in WireGuard tunnel via sing-box.", flush=True)
    os.execv(sing_box_path, [sing_box_path, "run", "-c", config_path])
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
