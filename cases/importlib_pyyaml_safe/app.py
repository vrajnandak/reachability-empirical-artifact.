import importlib

print("Starting controlled importlib + safe PyYAML test...")

yaml = importlib.import_module("yaml")

print("DYNAMIC_IMPORT: yaml module loaded")
print("PyYAML version:", yaml.__version__)

payload = """
name: test
role: user
"""

print("Calling yaml.safe_load through dynamically imported module...")

result = yaml.safe_load(payload)

print("RUNTIME_SAFE_BEHAVIOR_CONFIRMED: importlib -> yaml.safe_load")
print("yaml.safe_load returned:", result)
