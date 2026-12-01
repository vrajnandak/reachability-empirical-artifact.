import os
import ssl
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HOST = "127.0.0.1"
HTTPS_PORT = 18444

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CERT_FILE = os.path.join(BASE_DIR, "cert.pem")
KEY_FILE = os.path.join(BASE_DIR, "key.pem")


def ensure_certificate():
    if os.path.exists(CERT_FILE) and os.path.exists(KEY_FILE):
        return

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
    protocol_version = "HTTP/1.1"

    def log_message(self, format, *args):
        pass

    def do_GET(self):
        print(
            f"SERVER_RECEIVED path={self.path} "
            f"connection_fd={self.connection.fileno()}",
            flush=True,
        )

        if self.path == "/warmup":
            body = b"WARMUP_OK\n"

        elif self.path == "/secure":
            body = b"SECURE_OK\n"

        else:
            body = b"NOT_FOUND\n"
            self.send_response(404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            self.wfile.flush()
            return

        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()


def main():
    ensure_certificate()

    server = ThreadingHTTPServer(
        (HOST, HTTPS_PORT),
        TestHandler,
    )

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(
        certfile=CERT_FILE,
        keyfile=KEY_FILE,
    )

    server.socket = context.wrap_socket(
        server.socket,
        server_side=True,
    )

    print("HTTPS_SERVER_READY", flush=True)
    print(
        f"HTTPS_URL=https://{HOST}:{HTTPS_PORT}",
        flush=True,
    )
    print("SERVERS_READY", flush=True)

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()


if __name__ == "__main__":
    main()
