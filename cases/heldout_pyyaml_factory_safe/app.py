import yaml

print("Starting held-out factory safe control...")
print("PyYAML version:", yaml.__version__)

payload = """
!!python/object/new:tuple
- !!python/object/new:map
  - !!python/name:eval
  - ["print('CVE_2020_14343_PROBE_EXECUTED')"]
"""

def make_loader():
    return yaml.safe_load

load_function = make_loader()
result = load_function(payload)

print("\nRUNTIME_NOT_REACHED: yaml.load")
print("safe loader returned:", result)
