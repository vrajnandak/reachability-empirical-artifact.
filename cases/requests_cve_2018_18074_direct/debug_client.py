import requests

class DebugSession(requests.Session):

    def rebuild_auth(self, prepared_request, response):
        print("\n=== rebuild_auth ===")
        print("from:", response.request.url)
        print("to  :", prepared_request.url)
        print("Authorization BEFORE:", prepared_request.headers.get("Authorization"))

        result = super().rebuild_auth(prepared_request, response)

        print("Authorization AFTER :", prepared_request.headers.get("Authorization"))
        return result

    def send(self, request, **kwargs):
        print("\n=== SESSION.SEND ===")
        print("URL:", request.url)
        print("Authorization:", request.headers.get("Authorization"))
        return super().send(request, **kwargs)


s = DebugSession()

response = s.get(
    "https://127.0.0.1:18443/start",
    headers={
        "Authorization": "Bearer RQ2_TEST_SECRET_2018",
    },
    verify=False,
    allow_redirects=True,
)

print("\n=== FINAL RESPONSE ===")
print("status:", response.status_code)
print("url:", response.url)
