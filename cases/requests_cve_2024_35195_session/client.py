import requests

BASE = "https://127.0.0.1:18444"

session = requests.Session()

print("REQUEST_1 verify=False")

response1 = session.get(
    BASE + "/warmup",
    verify=False,
    timeout=10,
)

print("REQUEST_1_STATUS:", response1.status_code)
print("REQUEST_1_BODY:", response1.text.strip())

print()
print("REQUEST_2 verify=True")

try:
    response2 = session.get(
        BASE + "/secure",
        verify=True,
        timeout=10,
    )

    print("REQUEST_2_RESULT: SUCCESS")
    print("REQUEST_2_STATUS:", response2.status_code)
    print("REQUEST_2_BODY:", response2.text.strip())

except requests.exceptions.SSLError as e:
    print("REQUEST_2_RESULT: SSL_ERROR")
    print("REQUEST_2_ERROR:", type(e).__name__)
    print("REQUEST_2_MESSAGE:", str(e).splitlines()[0])

print()
print("FRESH_SESSION verify=True")

fresh = requests.Session()

try:
    fresh_response = fresh.get(
        BASE + "/secure",
        verify=True,
        timeout=10,
    )

    print("FRESH_RESULT: SUCCESS")
    print("FRESH_STATUS:", fresh_response.status_code)

except requests.exceptions.SSLError as e:
    print("FRESH_RESULT: SSL_ERROR")
    print("FRESH_ERROR:", type(e).__name__)
    print("FRESH_MESSAGE:", str(e).splitlines()[0])
