import yaml


print("Starting controlled getattr + PyYAML test...")

print("PyYAML version:", yaml.__version__)

payload = """
!!python/object/apply:os.system ["echo RUNTIME_VULNERABLE_BEHAVIOR_CONFIRMED"]
"""

print("Resolving yaml.load using getattr...")

load_function = getattr(yaml, "load")

print("GETATTR_RESOLVED: yaml.load")

print("\nCalling dynamically resolved yaml.load...")

result = load_function(payload, Loader=yaml.Loader)

print("\nRUNTIME_REACHED: getattr -> yaml.load")
print("yaml.load returned:", result)
