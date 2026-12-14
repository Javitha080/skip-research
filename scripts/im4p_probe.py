import pyimg4
from pyimg4 import IM4P

print('pyimg4 members:', [x for x in dir(pyimg4) if not x.startswith('_')])
print('IM4P methods:', [m for m in dir(IM4P) if not m.startswith('_')])

data = open(r'C:\3uTools\iPhone13,2,iPhone13,3_27.2.1_24B156_Restore\Firmware\141-10105-224.dmg.aea.mtree', 'rb').read()
im4p = IM4P.parse(data)
print('type:', im4p.type)
print('subtype:', im4p.subtype)
print('desc:', im4p.description)
print('payload len:', len(im4p.payload))
