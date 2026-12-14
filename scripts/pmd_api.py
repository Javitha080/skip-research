"""Introspect pymobiledevice3 lockdown client API for starting services."""
import asyncio

from pymobiledevice3.lockdown import create_using_usbmux


async def main():
    ld = await create_using_usbmux()
    print("type:", type(ld).__name__)
    print("mro:", [c.__name__ for c in type(ld).__mro__])
    meths = [m for m in dir(ld) if not m.startswith("_")]
    print("methods:", meths)
    for m in meths:
        if "service" in m.lower() or "start" in m.lower():
            obj = getattr(ld, m)
            print("  ", m, "->", obj)


asyncio.run(main())
