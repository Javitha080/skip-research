#!/usr/bin/env python3
"""Build the iOS 27 -> 27.2.1 CVE catalog from Apple CSAF JSON.

Inputs (raw, unmodified Apple advisories):
    cve/raw/ios-27.0-149034.json    APPLE-SA-149034  iOS 27 / iPadOS 27
    cve/raw/ios-27.2-149230.json    APPLE-SA-149230  iOS 27.2 / iPadOS 27.2
    cve/raw/ios-27.2.1-149715.json  APPLE-SA-149715  iOS 27.2.1 / iPadOS 27.2.1
    cve/raw/ios-27.3-150141.json    APPLE-SA-150141  iOS 27.3 / iPadOS 27.3

fixed_in semantics:
    fixed_in <= 27.2.1  -> the fix is present in the target build 24B156 (bug CLOSED).
    fixed_in == 27.3    -> the fix shipped AFTER 24B156; the bug is PRESENT (OPEN)
                           on the target. 27.3 entries are the usable-vuln set.

Outputs:
    cve/catalog.json   one record per CVE, normalized
    cve/catalog.md     human-readable tables grouped by component

The catalog is derived only from Apple's CSAF documents. No secondary
summaries, no inferred CVSS. Every field maps to a field in the source file.
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent
SOURCES = {
    "27.0": ("cve/raw/ios-27.0-149034.json", "APPLE-SA-149034", "https://support.apple.com/en-us/149034"),
    "27.2": ("cve/raw/ios-27.2-149230.json", "APPLE-SA-149230", "https://support.apple.com/en-us/149230"),
    "27.2.1": ("cve/raw/ios-27.2.1-149715.json", "APPLE-SA-149715", "https://support.apple.com/en-us/149715"),
    "27.3": ("cve/raw/ios-27.3-150141.json", "APPLE-SA-150141", "https://support.apple.com/en-us/150141"),
    "27.3.1": ("cve/raw/ios-27.3.1-150281.json", "APPLE-SA-150281", "https://support.apple.com/en-us/150281"),
}

# Components whose code is reachable with no app context, on a hello-locked
# device with Wi-Fi up, Bluetooth on, USB attached. This is a mechanical map
# from the advisory "title" field to the surface; it is not a claim that a
# specific bug is exploitable. See cve/surface-map.md for the reasoning.
SURFACE = {
    # USB / lockdown / boot-time userland: host-controlled bytes reach lockdownd
    # and the small set of pre-activation services.
    "USB": ["usb-host"],
    "IOKit": ["usb-host", "kernel-interface"],
    "Security": ["cert-validation", "lockdown-daemon"],
    "Sandbox": ["sandbox-kernel"],
    "Sandbox Profiles": ["sandbox-kernel"],
    "Kernel": ["kernel-interface"],
    # Radios: up before activation.
    "Wi-Fi": ["wifi-frame"],
    "Wi-Fi Connectivity": ["wifi-frame"],
    "Thread": ["thread-radio"],
    "Baseband": ["baseband-radio"],
    "Bluetooth": ["bt-radio"],
    "Core Bluetooth": ["bt-radio"],
    "AccessorySetupKit": ["bt-radio"],
    "AirPlay": ["bt-radio", "lan"],
    "rapportd": ["lan"],
    "Telephony": ["baseband-radio"],
    "NetworkExtension": ["lan"],
    # Setup Assistant web sheet (captive portal). If the sheet exists on
    # 27.2.1, WebKit content is attacker-controlled over Wi-Fi.
    "WebKit": ["setup-web"],
    "WebKit Canvas": ["setup-web"],
    "WebKit Process Model": ["setup-web"],
    "App Store": ["setup-web"],  # WebContent sandbox escape class
    # Everything else needs an app, an unlocked UI, or a file the attacker
    # cannot deliver before activation.
    # 27.3 additions (OPEN on 24B156 -- fix shipped after the target build).
    "mDNSResponder": ["lan"],            # crafted network packet -> OOB read
    "Always-On Processor": ["lan"],      # remote / privileged-network-position
    "CoreIO": ["usb-host"],              # malicious USB device -> kernel read
    "Siri": ["app-only"],                # path handling -> protected fs write
    "Software Update": ["app-only"],     # authorization -> protected fs write
    "TCC": ["app-only"],                 # race -> sandbox escape
    "FaceTime": ["app-only"],            # OOB write -> sandbox escape
    "AppleMobileFileIntegrity": ["app-only"],  # AMFI logic -> elevated privileges
    "Accounts": ["app-only"],
    "BackBoardServices": ["app-only"],
    "Secure Exclaves": ["kernel-interface"],
    "APFS": ["kernel-interface"],
    "IOSurfaceAccelerator": ["app-only"],
    "Compression": ["app-only"],         # kernel info leak needs a decode caller
    "libxslt": ["setup-web"],
    "WebKit Storage": ["setup-web"],
    "WebRTC": ["setup-web"],
    "BOM": ["app-only"],
    "Apple Neural Engine": ["app-only"],
    "IOThunderboltFamily": ["app-only"],
    "IOHIDFamily": ["app-only"],
    "CoreAccessories": ["app-only"],
    "FrontBoard": ["app-only"],
    "Game Center": ["app-only"],
    "ImageIO": ["app-only"],
    "CoreGraphics": ["app-only"],
    "CoreMedia": ["app-only"],
    "CoreAudio": ["app-only"],
    "CoreText": ["app-only"],
    "FontParser": ["app-only"],
    "SceneKit": ["app-only"],
    "Model I/O": ["app-only"],
    "AVEVideoEncoder": ["app-only"],
    "AppleAVD": ["app-only"],
    "AudioToolbox": ["app-only"],
    "VideoToolbox": ["app-only"],
    "libarchive": ["app-only"],
    "ArchiveUtility": ["app-only"],
    "copyfile": ["app-only"],
    "Storage": ["app-only"],
    "MobileBackup": ["app-only"],  # service refused pre-activation (measured)
}

# Primitives that would matter on the way to a home screen, strongest first.
PRIMITIVE = {
    "Kernel": "kernel-rw/lpe",
    "IOKit": "kernel-rw/lpe",
    "USB": "kernel-info/panic",
    "Baseband": "baseband-dos",
    "Bluetooth": "bt-rce/dos",
    "Core Bluetooth": "bt-rce",
    "Wi-Fi": "wifi-rce/dos",
    "Wi-Fi Connectivity": "wifi-info",
    "Thread": "thread-join",
    "Security": "trust-bypass",
    "Sandbox": "sandbox-escape",
    "Sandbox Profiles": "sandbox-info",
    "Storage": "rootfs-write",
    "MobileBackup": "file-rw",
    "WebKit": "web-rce",
    "WebKit Canvas": "web-uaf",
    "WebKit Process Model": "web-sandbox-escape",
    "App Store": "web-sandbox-escape",
    "CoreMedia": "sandbox-escape",
    "copyfile": "quarantine-bypass",
    # 27.3 primitives (OPEN on 24B156), stage-ordered toward a home screen.
    "Kernel": "kernel-rw/lpe",           # now includes REMOTE kernel bugs (132463/132534/132460) + UAF->root (132409)
    "mDNSResponder": "info-leak",
    "rapportd": "lan-rce/dos",
    "Always-On Processor": "aop-memcorrupt",
    "CoreIO": "kernel-info/panic",
    "Siri": "protected-fs-write",        # stage-4 primitive: fs write
    "Software Update": "protected-fs-write",
    "TCC": "sandbox-escape",             # stage-3 primitive
    "FaceTime": "sandbox-escape",
    "AppleMobileFileIntegrity": "priv-escalation",
    "Accounts": "auth-state",
    "BackBoardServices": "keylog",
    "Secure Exclaves": "kmem-bypass",
    "APFS": "kernel-memory",
    "IOSurfaceAccelerator": "kernel-memory",
    "Compression": "kernel-info",
    "Logging": "kernel-info/dos",
}

IMPACT_CLASS = [
    (re.compile(r"arbitrary code execution with kernel privileges|execute arbitrary code with kernel privileges", re.I), "kernel-code-exec"),
    (re.compile(r"arbitrary code execution|execute arbitrary code", re.I), "code-exec"),
    (re.compile(r"read and write arbitrary files", re.I), "arbitrary-file-rw"),
    (re.compile(r"gain root|root privileges", re.I), "root"),
    (re.compile(r"bypass certificate validation|certificate validation", re.I), "trust-bypass"),
    (re.compile(r"corrupt kernel memory|write kernel memory|read kernel memory|kernel memory layout|disclose kernel memory", re.I), "kernel-memory"),
    (re.compile(r"break out of .*sandbox|circumvent sandbox", re.I), "sandbox-escape"),
    (re.compile(r"corrupt process memory|memory corruption", re.I), "memory-corruption"),
    (re.compile(r"denial-of-service|unexpected system termination|unexpected app termination|unexpected process", re.I), "dos"),
    (re.compile(r"access sensitive|protected user data|user data|files|photographs|photos|keychain|fingerprint", re.I), "info-disclosure"),
    (re.compile(r"pair|pairing", re.I), "pairing-bypass"),
]


def classify(impact: str) -> list[str]:
    return [label for rx, label in IMPACT_CLASS if rx.search(impact)]


def main() -> None:
    records = []
    release_meta = {}
    for rel, (path, advisory, url) in SOURCES.items():
        raw = pathlib.Path(path).read_bytes()
        d = json.loads(raw)
        release_meta[rel] = {
            "advisory": advisory,
            "url": url,
            "sha256": hashlib.sha256(raw).hexdigest(),
            "document_version": d["document"]["tracking"]["version"],
            "initial_release": d["document"]["tracking"]["initial_release_date"],
            "current_release": d["document"]["tracking"]["current_release_date"],
            "entries": len(d["vulnerabilities"]),
        }
        for v in d["vulnerabilities"]:
            notes = {n.get("title"): n.get("text") for n in v.get("notes", [])}
            impact = notes.get("Impact", "")
            title = v.get("title", "")
            records.append({
                "cve": v["cve"],
                "component": title,
                "impact": impact,
                "description": notes.get("Description", ""),
                "available_for": notes.get("Available for", ""),
                "fixed_in": rel,
                "advisory": advisory,
                "advisory_url": url,
                "surfaces": SURFACE.get(title, ["unmapped"]),
                "primitive": PRIMITIVE.get(title, "unmapped"),
                "impact_class": classify(impact),
                "acknowledgments": v.get("acknowledgments", []),
                "references": [r.get("url") for r in v.get("references", []) if r.get("url")],
            })

    records.sort(key=lambda r: (r["component"].lower(), r["cve"]))
    out = {
        "generated_from": "Apple CSAF JSON only",
        "releases": release_meta,
        "counts": {
            "total": len(records),
            "by_release": {rel: sum(1 for r in records if r["fixed_in"] == rel) for rel in SOURCES},
            "by_component": {},
            "by_surface": {},
            "by_impact_class": {},
        },
        "cves": records,
    }
    for key in ("by_component", "by_surface", "by_impact_class"):
        counter = {}
        for r in records:
            values = [r["component"]] if key == "by_component" else (
                r["surfaces"] if key == "by_surface" else r["impact_class"])
            for value in values:
                counter[value] = counter.get(value, 0) + 1
        out["counts"][key] = dict(sorted(counter.items(), key=lambda kv: (-kv[1], kv[0])))

    (ROOT / "catalog.json").write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")

    lines = []
    lines.append("# iOS 27 -> 27.3.1 CVE catalog\n")
    lines.append("Generated from Apple CSAF JSON only. Counts are entry counts per advisory; "
                 "the advisories share no CVE, so the union is the sum.\n")
    lines.append("| Release | Advisory | Entries | Document version | Source SHA-256 |")
    lines.append("|---|---|---|---|---|")
    for rel, meta in release_meta.items():
        lines.append(f"| {rel} | [{meta['advisory']}]({meta['url']}) | {meta['entries']} | {meta['document_version']} | `{meta['sha256'][:16]}…` |")
    lines.append(f"\n**Union: {len(records)} CVEs.**\n")
    lines.append("## Counts by component\n")
    lines.append("| Component | CVEs | Caveat |")
    lines.append("|---|---|---|")
    caveat = {
        "Kernel": "requires an existing kernel interface / code exec",
        "WebKit": "requires web content in a pre-activation web view (setup web sheet) or an app",
        "Security": "mostly app context; trust-bypass class marked separately",
    }
    for comp, n in out["counts"]["by_component"].items():
        lines.append(f"| {comp} | {n} | {caveat.get(comp, '')} |")
    lines.append("\n## All entries\n")
    lines.append("| CVE | Component | Fixed in | Impact | Primitive | Surface |")
    lines.append("|---|---|---|---|---|---|")
    for r in records:
        impact = r["impact"].replace("|", "\\|")
        lines.append(f"| {r['cve']} | {r['component']} | {r['fixed_in']} | {impact} | {r['primitive']} | {', '.join(r['surfaces'])} |")
    (ROOT / "catalog.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote catalog.json / catalog.md: {len(records)} CVEs")
    for rel, meta in release_meta.items():
        print(f"  {rel}: {meta['entries']} entries, sha256={meta['sha256']}")


if __name__ == "__main__":
    main()
