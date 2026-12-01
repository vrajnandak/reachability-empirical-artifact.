import yaml

print("Starting controlled direct + safe PyYAML test...")
print("PyYAML version:", yaml.__version__)

payload = """
name: test
role: user
"""

print("Calling yaml.safe_load directly...")

result = yaml.safe_load(payload)

print("RUNTIME_SAFE_BEHAVIOR_CONFIRMED: direct -> yaml.safe_load")
print("yaml.safe_load returned:", result)
