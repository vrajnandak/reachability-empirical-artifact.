import yaml

print("Starting held-out callback safe control...")
print("PyYAML version:", yaml.__version__)

payload = """
!!python/object/new:tuple
- !!python/object/new:map
  - !!python/name:eval
  - ["print('CVE_2020_14343_PROBE_EXECUTED')"]
"""

def dispatch(loader, data):
    return loader(data)

result = dispatch(yaml.safe_load, payload)

print("\nRUNTIME_NOT_REACHED: yaml.load")
print("safe loader returned:", result)
