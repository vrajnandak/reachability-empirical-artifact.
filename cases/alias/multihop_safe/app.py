import yaml

payload = """
!!python/object/new:tuple
- !!python/object/new:map
  - !!python/name:eval
  - ["print('CVE_2020_14343_PROBE_EXECUTED')"]
"""

first_loader = yaml.safe_load
second_loader = first_loader
third_loader = second_loader

print("CASE: alias_multihop_safe")
print("PyYAML:", yaml.__version__)
result = third_loader(payload)
print("RUNTIME_SAFE: three-hop callable alias -> yaml.safe_load")
