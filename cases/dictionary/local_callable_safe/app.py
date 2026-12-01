import yaml

payload = """
!!python/object/new:tuple
- !!python/object/new:map
  - !!python/name:eval
  - ["print('CVE_2020_14343_PROBE_EXECUTED')"]
"""

handlers = {
    "deserialize": yaml.load,
    "safe": yaml.safe_load,
}
selected_loader = handlers["safe"]

print("CASE: dictionary_local_callable_safe")
print("PyYAML:", yaml.__version__)
result = selected_loader(payload)
print("RUNTIME_SAFE: constant-key lookup selects yaml.safe_load")
