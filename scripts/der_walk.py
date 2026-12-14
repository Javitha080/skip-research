"""Proper DER walker for the BBTicket (Apple baseband ticket, OID 1.2.840.113635.100.3.3)."""
import sys


def parse_tag(data, i):
    tag = data[i]
    i += 1
    if (tag & 0x1F) == 0x1F:  # multi-byte tag number
        tagnum = 0
        while True:
            b = data[i]
            i += 1
            tagnum = (tagnum << 7) | (b & 0x7F)
            if not (b & 0x80):
                break
        tag = (tag << 8) | tagnum  # keep raw marker + number
    ln = data[i]
    i += 1
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(data[i:i + n], "big")
        i += n
    return tag, ln, i


def walk(data, depth=0, maxd=6, path=""):
    i = 0
    out = []
    while i < len(data):
        try:
            tag, ln, i = parse_tag(data, i)
        except Exception:
            break
        body = data[i:i + ln]
        i += ln
        constructed = bool((tag >> 5 if tag < 0x100 else (tag >> 13)) & 1) if tag < 0x100 else True
        # determine constructed from original low bits of first byte
        first = tag if tag < 0x100 else (tag >> 8)
        constructed = bool(first & 0x20)
        tstr = hex(tag) if tag < 0x100 else "tag%d" % (tag & 0xFFFF)
        if constructed and depth < maxd:
            out.append(("  " * depth) + tstr + " [%d] {" % ln)
            out.extend(walk(body, depth + 1, maxd))
            out.append(("  " * depth) + "}")
        else:
            # leaf: show hex, and try UTF8/oid decode
            desc = body[:40].hex()
            if first & 0x1F == 0x06:
                # OID
                vals = []
                b = body
                v = 0
                for j, c in enumerate(b):
                    v = (v << 7) | (c & 0x7F)
                    if not (c & 0x80):
                        vals.append(str(v // 40) + "." + str(v % 40) if j == 0 else str(v))
                        v = 0
                desc = "OID " + ".".join(vals[:1]) + "." + ".".join(str(x) for x in vals[1:])
            elif all(32 <= c < 127 for c in body[:20]) and len(body) < 120:
                desc = repr(body.decode())
            out.append(("  " * depth) + tstr + " [%d] %s" % (ln, desc[:120]))
    return out


data = open(sys.argv[1], "rb").read()
print("\n".join(walk(data)))
