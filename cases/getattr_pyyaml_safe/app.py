import yaml

print("Starting controlled getattr + safe PyYAML test...")
print("PyYAML version:", yaml.__version__)

payload = """
name: test
role: user
"""

print("Resolving yaml.safe_load using getattr...")

load_function = getattr(yaml, "safe_load")

print("GETATTR_RESOLVED: yaml.safe_load")

print("Calling dynamically resolved yaml.safe_load...")

result = load_function(payload)

print("RUNTIME_SAFE_BEHAVIOR_CONFIRMED: getattr -> yaml.safe_load")
print("yaml.safe_load returned:", result)
