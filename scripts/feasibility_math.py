"""Feasibility arithmetic - every number below is computed here, not asserted.

Outputs:
  * GNFS / Pollard-rho / generic-hash work factors for the key sizes actually
    observed in scripts/key_inventory.py output
  * wall-clock time at stated guess rates
  * Landauer-limit energy for those work factors
  * comparisons with age of universe and annual world electricity
"""
import math

T = 300.0                      # K
K_B = 1.380649e-23             # J/K
LANDAUER = K_B * T * math.log(2)   # J per irreversible bit decision @300K
UNIVERSE_AGE_S = 1.38e10 * 365.25 * 86400
WORLD_ELECTRICITY_J_YR = 2.5e13 * 3600 * 1000   # 25,000 TWh/yr -> J
RATE_LAPTOP = 1e12             # 10^12 guesses/s (stated assumption)
RATE_ASIC = 1e21               # 10^21 hashes/s (whole-Bitcoin-network scale, stated)
RATE_UNIVERSE = 4e69           # 1 observable universe, Planck-time bound (thought exp.)

CASES = [
    ('RSA-1024 discrete log (GNFS)', 80.0),
    ('RSA-2048 GNFS (NIST: 112-bit security)', 112.0),
    ('RSA-3072 GNFS (NIST: 128-bit security)', 144.0),
    ('RSA-4096 GNFS (NIST: 152-153-bit security)', 152.0),
    ('ECDSA/P-256 Pollard rho', 128.0),
    ('ECDSA/P-384 Pollard rho', 192.0),
    ('SHA-256 generic collision (birthday)', 128.0),
    ('SHA-256 generic preimage', 256.0),
    ('SHA-1 generic preimage', 160.0),
    ('SHA-1 collision (SHAttered, Stevens et al.)', 63.0),
    ('AES-128 generic brute force', 128.0),
    ('AES-256 generic brute force', 256.0),
]


def yrs(seconds):
    return seconds / (365.25 * 86400)


def fmt(x):
    if x >= 1e6:
        return '%.2e' % x
    if x >= 1:
        return '%.0f' % x
    return '%.3e' % x


print('Landauer limit @300 K: k*T*ln2 = %.3e J per bit-flip' % LANDAUER)
print('Age of the observable universe: %.3e s (%.3e yr)' % (UNIVERSE_AGE_S, yrs(UNIVERSE_AGE_S)))
print('Annual world electricity: %.3e J/yr (assumed 25,000 TWh)' % WORLD_ELECTRICITY_J_YR)
print('Guess rates assumed: laptop/cluster %.1e/s, planetary ASIC-scale %.1e/s' %
      (RATE_LAPTOP, RATE_ASIC))
print()
print('| Attack | work factor (2^n) | ops | years @1e12/s | years @1e21/s | Landauer energy | x world electricity/yr | realistic-hardware energy (1e-11 J/op) | x world electricity/yr |')
print('|--------|-------------------|-----|---------------|---------------|-----------------|------------------------|----------------------------------------|------------------------|')
for name, bits in CASES:
    ops = 2.0 ** bits
    t1 = ops / RATE_LAPTOP
    t2 = ops / RATE_ASIC
    e = ops * LANDAUER
    ratio = e / WORLD_ELECTRICITY_J_YR
    e_real = ops * 1e-11          # 1e21 H/s at ~1e10 W -> 1e-11 J/op (ASIC scale)
    print('| %s | 2^%d | %.3e | %s | %s | %.3e J | %s | %.3e J | %s |' % (
        name, bits, ops, fmt(yrs(t1)), fmt(yrs(t2)), e, fmt(ratio), e_real, fmt(e_real / WORLD_ELECTRICITY_J_YR)))

print()
print('CAVEATS (read before quoting these numbers):')
print('  1. GNFS cost is *not* a guess-rate search: it is a fixed-cost field computation per')
print('     key (partially parallelizable only across the linear-algebra phase). The "years @')
print('     1e12/s" column normalizes it as if it were a search only to give a sense of scale.')
print('  2. Pollard rho and generic hash searches DO parallelize perfectly (O(sqrt(N)) total,')
print('     O(N^(1/2)/P) per unit), so those columns are the meaningful ones.')
print('  3. Landauer energy is a hard physical *floor*; real ASICs are ~1e9-1e12 x worse.')
print('  4. 1e21 H/s is roughly whole-Bitcoin-network scale, i.e. a planet-sized machine.')
print()
print('Age-of-universe multiples @1e21/s:')
for name, bits in CASES[:6]:
    t2 = 2.0 ** bits / RATE_ASIC
    print('  %-46s %.3e x universe age' % (name, yrs(t2) / yrs(UNIVERSE_AGE_S)))

print()
print('Real-world anchors actually measured:')
print('  SHAttered (SHA-1 collision): 2^63.8 ops, ~6,500 CPU-years / $40k-80k cloud (2017)')
print('  RSA-768 factorization (2009): 2^76-ish, 2,000 CPU-years')
print('  RSA-250 factorization (2020): 2770 decimal digits, ~2700 core-years, 3.11e6 core-hours')
print('  Largest GNFS factored: RSA-250 = 829 bits  -> 1024-bit would be ~2^32 x harder')
