import requests

AUTH_VALUE = "Bearer RQ2_TEST_SECRET_2018"

handlers = {
    "get": requests.get,
}

request_get = handlers["get"]

response = request_get(
    "https://127.0.0.1:18443/start",
    headers={"Authorization": AUTH_VALUE},
    verify=False,
    allow_redirects=True,
    timeout=10,
)

print("FINAL_STATUS:", response.status_code)
print("FINAL_BODY:", response.text)
