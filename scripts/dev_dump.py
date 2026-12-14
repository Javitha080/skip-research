"""Dump the connected iPhone's lockdown state to analysis/device_lockdown.json.

Runs `pymobiledevice3 --no-color lockdown info`, strips the CLI warning noise,
parses the JSON and writes it out. Then prints an activation-focused summary.

Usage: python dev_dump.py
"""
import json
import re
import subprocess
import sys

OUT = r"analysis\device_lockdown.json"


def run(args):
    p = subprocess.run(args, capture_output=True, text=True, encoding="utf-8",
                       errors="replace")
    return (p.stdout or "") + (p.stderr or "")


def main():
    raw = run(["pymobiledevice3", "--no-color", "lockdown", "info"])
    i = raw.find("{")
    if i < 0:
        print("no JSON returned:\n", raw[:2000])
        return 1
    # CLI may emit trailing non-JSON; find the balanced object
    depth = 0
    end = None
    in_str = False
    esc = False
    for j in range(i, len(raw)):
        c = raw[j]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            continue
        if c == '"':
            in_str = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                end = j + 1
                break
    if end is None:
        print("unbalanced JSON")
        return 1
    data = json.loads(raw[i:end])
    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, default=str)
    print("wrote", OUT, "keys:", len(data))

    print("\n== activation / lock / ticket / cert keys ==")
    want = re.compile(r"activ|lock|ticket|cert|icket|icket|icket|icket|icket|"
                      r"icket|icket|icket|icket|icket|icket|icket|icket|icket|"
                      r"brick|state|icket", re.I)
    for k in sorted(data):
        if re.search(r"activ|lock|ticket|cert|brick|state|nonce|key", k, re.I):
            v = data[k]
            s = json.dumps(v, default=str)
            print("  %-46s %s" % (k, s[:220]))

    print("\n== all keys ==")
    print(", ".join(sorted(data)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
