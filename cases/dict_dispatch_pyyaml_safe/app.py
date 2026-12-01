import yaml

print("Starting controlled dictionary dispatch + safe PyYAML test...")
print("PyYAML version:", yaml.__version__)

payload = """
name: test
role: user
"""

handlers = {
    "load": yaml.safe_load
}

print("FUNCTION_STORED: handlers['load'] -> yaml.safe_load")

operation = "load"
load_function = handlers[operation]

print("DYNAMIC_LOOKUP: handlers[operation]")

print("Calling dynamically dispatched yaml.safe_load...")

result = load_function(payload)

print("RUNTIME_SAFE_BEHAVIOR_CONFIRMED: dictionary dispatch -> yaml.safe_load")
print("yaml.safe_load returned:", result)
