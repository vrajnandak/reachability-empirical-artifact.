import yaml
from functools import partial

print("Starting held-out partial safe control...")
print("PyYAML version:", yaml.__version__)

payload = """
!!python/object/new:tuple
- !!python/object/new:map
  - !!python/name:eval
  - ["print('CVE_2020_14343_PROBE_EXECUTED')"]
"""

load_function = partial(yaml.safe_load)
result = load_function(payload)

print("\nRUNTIME_NOT_REACHED: yaml.load")
print("safe loader returned:", result)
