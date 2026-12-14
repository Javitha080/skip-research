"""Run rizin non-interactively, strip ANSI colors, print raw.

Usage: python scripts/rz.py <binary> <rizin commands separated by ';'...>
   or: python scripts/rz.py <binary> --script <file-with-one-command-per-line>
"""
import re
import subprocess
import sys

RIZIN = r"D:\Pentesting\rizin-0.9.1\rizin-win-installer-vs2019_static-64\bin\rizin.exe"
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def run(binary, cmds, timeout=900):
    arg = "; ".join(cmds) if isinstance(cmds, list) else cmds
    p = subprocess.run([RIZIN, "-q", "-e", "scr.color=0", "-c", arg, binary],
                       capture_output=True, timeout=timeout)
    out = p.stdout.decode("utf-8", "replace")
    err = p.stderr.decode("utf-8", "replace")
    return ANSI.sub("", out), ANSI.sub("", err)


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    binary = sys.argv[1]
    out_path = None
    if "--out" in sys.argv:
        i = sys.argv.index("--out")
        out_path = sys.argv[i + 1]
        del sys.argv[i:i + 2]
    if sys.argv[2] == "--script":
        with open(sys.argv[3], encoding="utf-8") as f:
            cmds = [l.rstrip("\n") for l in f if l.strip() and not l.startswith("#")]
    else:
        cmds = "; ".join(sys.argv[2:])
    out, err = run(binary, cmds)
    if out_path:
        with open(out_path, "w", encoding="utf-8", errors="replace") as f:
            f.write(out)
            if err.strip():
                f.write("\n--- stderr ---\n" + err)
    else:
        sys.stdout.write(out)
        if err.strip():
            sys.stderr.write(err)
