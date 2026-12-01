import yaml

print("Starting controlled alias + safe PyYAML test...")
print("PyYAML version:", yaml.__version__)

payload = """
name: test
role: user
"""

print("Creating alias: load = yaml.safe_load")

load = yaml.safe_load

print("ALIAS_CREATED: load -> yaml.safe_load")

print("Calling aliased yaml.safe_load...")

result = load(payload)

print("RUNTIME_SAFE_BEHAVIOR_CONFIRMED: alias -> yaml.safe_load")
print("yaml.safe_load returned:", result)
