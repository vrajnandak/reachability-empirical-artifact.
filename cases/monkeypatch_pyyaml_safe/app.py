import yaml

print("Starting controlled monkeypatch + safe PyYAML test...")
print("PyYAML version:", yaml.__version__)

payload = """
name: test
role: user
"""

original_safe_load = yaml.safe_load

def patched_safe_load(data):
    print("MONKEYPATCHED_FUNCTION: forwarding to original yaml.safe_load")
    return original_safe_load(data)

print("Applying monkey patch: yaml.safe_load = patched_safe_load")

yaml.safe_load = patched_safe_load

print("MONKEYPATCH_APPLIED")

print("Calling monkey-patched yaml.safe_load...")

result = yaml.safe_load(payload)

print("RUNTIME_SAFE_BEHAVIOR_CONFIRMED: monkeypatch -> yaml.safe_load")
print("yaml.safe_load returned:", result)
