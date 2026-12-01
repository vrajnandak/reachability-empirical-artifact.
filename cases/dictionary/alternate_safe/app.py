import yaml

payload = """
!!python/object/new:tuple
- !!python/object/new:map
  - !!python/name:eval
  - ["print('CVE_2020_14343_PROBE_EXECUTED')"]
"""

handlers = {
    "safe": yaml.safe_load,
}
dispatch_table = handlers
selected_loader = dispatch_table["safe"]

print("CASE: dictionary_aliased_table_safe")
print("PyYAML:", yaml.__version__)
result = selected_loader(payload)
print("RUNTIME_SAFE: aliased dictionary lookup selects yaml.safe_load")
