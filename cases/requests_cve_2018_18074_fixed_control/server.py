import os
import ssl
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
HTTPS_PORT = 18443
HTTP_PORT = 18081

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CERT_FILE = os.path.join(BASE_DIR, "cert.pem")
KEY_FILE = os.path.join(BASE_DIR, "key.pem")


def ensure_certificate():
    if os.path.exists(CERT_FILE) and os.path.exists(KEY_FILE):
        return

    print("Generating self-signed certificate...", flush=True)

    subprocess.run(
        [
            "openssl", "req",
            "-x509",
            "-newkey", "rsa:2048",
            "-keyout", KEY_FILE,
            "-out", CERT_FILE,
            "-days", "1",
            "-nodes",
            "-subj", "/CN=127.0.0.1",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


class TestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        auth = self.headers.get("Authorization")
        cookie = self.headers.get("Cookie")
        port = self.server.server_port

        # HTTPS endpoint:
        # https://127.0.0.1:18443/start
        #
        # Redirect to:
        # http://127.0.0.1:18081/final
        if port == HTTPS_PORT and self.path == "/start":
            print(
                f"HTTPS_RECEIVED path={self.path} "
                f"authorization={auth!r} cookie={cookie!r}",
                flush=True,
            )

            self.send_response(302)
            self.send_header(
                "Location",
                f"http://{HOST}:{HTTP_PORT}/final"
            )
            self.send_header("Content-Length", "0")
            self.end_headers()
            return

        # HTTP redirected endpoint.
        if port == HTTP_PORT and self.path == "/final":
            print(
                f"HTTP_RECEIVED path={self.path} "
                f"authorization={auth!r} cookie={cookie!r}",
                flush=True,
            )

            body = b"FINAL_OK\n"

            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()


def main():
    ensure_certificate()

    http_server = ThreadingHTTPServer(
        (HOST, HTTP_PORT),
        TestHandler,
    )

    https_server = ThreadingHTTPServer(
        (HOST, HTTPS_PORT),
        TestHandler,
    )

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(
        certfile=CERT_FILE,
        keyfile=KEY_FILE,
    )

    https_server.socket = context.wrap_socket(
        https_server.socket,
        server_side=True,
    )

    print("HTTP_SERVER_READY", flush=True)
    print("HTTPS_SERVER_READY", flush=True)
    print(
        f"REDIRECT_TARGET=http://{HOST}:{HTTP_PORT}/final",
        flush=True,
    )
    print("SERVERS_READY", flush=True)

    import threading

    t1 = threading.Thread(
        target=http_server.serve_forever,
        daemon=True,
    )
    t2 = threading.Thread(
        target=https_server.serve_forever,
        daemon=True,
    )

    t1.start()
    t2.start()

    try:
        t1.join()
        t2.join()
    except KeyboardInterrupt:
        pass
    finally:
        http_server.shutdown()
        https_server.shutdown()


if __name__ == "__main__":
    main()
