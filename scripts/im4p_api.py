import inspect
from pyimg4 import IM4P

print('init sig:', inspect.signature(IM4P.__init__))
src = inspect.getsource(IM4P.__init__)
print(src[:2000])
