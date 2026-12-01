import yaml

print("Starting controlled decorator + safe PyYAML test...")

def safe_wrapper(function):
    def wrapped(payload):
        print("DECORATOR_WRAPPER: calling decorated function")
        return function(payload)
    return wrapped

@safe_wrapper
def process(payload):
    print("DECORATED_FUNCTION: calling yaml.safe_load")
    return yaml.safe_load(payload)

print("PyYAML version:", yaml.__version__)

payload = """
name: test
role: user
"""

print("Calling decorated function...")

result = process(payload)

print("RUNTIME_SAFE_BEHAVIOR_CONFIRMED: decorator -> yaml.safe_load")
print("yaml.safe_load returned:", result)
