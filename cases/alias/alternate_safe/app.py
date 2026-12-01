from yaml import safe_load as imported_loader
import yaml

payload = """
!!python/object/new:tuple
- !!python/object/new:map
  - !!python/name:eval
  - ["print('CVE_2020_14343_PROBE_EXECUTED')"]
"""

selected_loader = imported_loader

print("CASE: alias_imported_symbol_safe")
print("PyYAML:", yaml.__version__)
result = selected_loader(payload)
print("RUNTIME_SAFE: imported callable alias -> yaml.safe_load")
