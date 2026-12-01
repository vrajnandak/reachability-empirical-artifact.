import requests

AUTH_VALUE = "Bearer RQ2_TEST_SECRET_2018"

def fetch(url, **kwargs):
    return requests.get(url, **kwargs)

response = fetch(
    "https://127.0.0.1:18443/start",
    headers={"Authorization": AUTH_VALUE},
    verify=False,
    allow_redirects=True,
    timeout=10,
)

print("FINAL_STATUS:", response.status_code)
print("FINAL_BODY:", response.text)
