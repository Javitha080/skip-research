"""PoC #02 runtime verification: attempt lockdown start-service for each
claimed service on the paired UNACTIVATED iPhone13,2 (iOS 27.2.1, 24B156).

Read-only: starting a lockdown service only spawns a daemon that idles
waiting for a client; we close the connection immediately without sending
any commands. No activation commands, no sets, no file writes.
"""
import asyncio
import json

from pymobiledevice3.lockdown import create_using_usbmux

SERVICES = [
    # claimed reachable pre-activation by #02
    "com.apple.pcapd",
    "com.apple.syslog_relay",
    "com.apple.os_trace_relay",
    "com.apple.mobile.notification_proxy",
    "com.apple.afc",
    # claimed blocked by #02 (controls)
    "com.apple.mobile.installation_proxy",
    "com.apple.webinspector",
    "com.apple.afc2",
]

results = {}


async def main():
    ld = await create_using_usbmux()
    vals = ld.all_values
    results["_device"] = {
        "ProductVersion": vals.get("ProductVersion"),
        "BuildVersion": vals.get("BuildVersion"),
        "ActivationState": vals.get("ActivationState"),
        "TrustedHostAttached": vals.get("TrustedHostAttached"),
    }
    print("device:", json.dumps(results["_device"]))

    for svc in SERVICES:
        try:
            conn = await ld.start_lockdown_service(svc)
            info = str(conn)
            try:
                conn.close()
            except Exception:
                pass
            results[svc] = {"started": True, "detail": info[:200]}
            print("STARTED  ", svc, "->", info[:120])
        except Exception as e:
            results[svc] = {"started": False, "error": "%s: %s" % (type(e).__name__, e)}
            print("DENIED   ", svc, "->", type(e).__name__, str(e)[:300])

    with open(r"analysis\poc02_runtime.json", "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)
    print("\nwrote analysis/poc02_runtime.json")


asyncio.run(main())
