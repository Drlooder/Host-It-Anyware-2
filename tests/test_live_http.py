from contextlib import closing
from hashlib import sha256
from http.client import HTTPConnection
from http.cookies import SimpleCookie
import os
from pathlib import Path
import re
import socket
from subprocess import DEVNULL, Popen
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
from unittest import TestCase
from urllib.parse import urlencode

import psutil


PROJECT = Path(__file__).resolve().parents[1]
CHUNK = b"Host It Anyware\n" * (64 * 1024)
CHUNKS = 128


class LiveHTTPTests(TestCase):
    def test_large_transfer_through_waitress(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        with TemporaryDirectory(prefix="hostit-http-") as directory:
            temporary = Path(directory)
            storage = temporary / "storage"
            storage.mkdir()
            environment = {
                **os.environ,
                "HOSTIT_INSTANCE": str(temporary / "instance"),
                "HOSTIT_STORAGE": str(storage),
            }
            with Popen(
                [sys.executable, "-B", str(PROJECT / "app.py"), "--host", "127.0.0.1", "--port", str(port)],
                env=environment, stdout=DEVNULL,
            ) as server:
                try:
                    self.exercise_server(port, server)
                finally:
                    if server.poll() is None:
                        # Windows virtual environments can launch a child interpreter.
                        children = psutil.Process(server.pid).children(recursive=True)
                        for child in reversed(children):
                            child.terminate()
                        psutil.wait_procs(children, timeout=5)
                        if server.poll() is None:
                            server.terminate()
                    server.wait(timeout=10)

    def exercise_server(self, port, server):
        cookies = SimpleCookie()

        def request(path, data=None):
            with closing(HTTPConnection("127.0.0.1", port, timeout=10)) as connection:
                headers = {"Cookie": "; ".join(morsel.OutputString(attrs=[]) for morsel in cookies.values())}
                if data is not None:
                    headers["Content-Type"] = "application/x-www-form-urlencoded"
                connection.request("GET" if data is None else "POST", path, data, headers)
                response = connection.getresponse()
                for name, value in response.getheaders():
                    if name.lower() == "set-cookie":
                        cookies.load(value)
                return response.status, response.read()

        def form(path, data):
            status, body = request(path)
            self.assertEqual(status, 200)
            token = re.search(rb'name="csrf_token" value="([^"]+)"', body)[1].decode()
            return request(path, urlencode({"csrf_token": token, **data}))

        ready_by = monotonic() + 10
        while True:
            try:
                self.assertEqual(request("/auth")[0], 200)
                break
            except OSError:
                if server.poll() is not None or monotonic() >= ready_by:
                    self.fail("Waitress did not start.")
                sleep(0.1)

        credentials = {"username": "transfer-check", "password": "local test password"}
        self.assertEqual(form("/sign-up", dict(credentials, password_verify=credentials["password"]))[0], 303)
        self.assertEqual(form("/auth", credentials)[0], 303)
        status, body = request("/upload")
        self.assertEqual(status, 200)
        token = re.search(rb'name="csrf_token" value="([^"]+)"', body)[1].decode()
        cookie = "; ".join(morsel.OutputString(attrs=[]) for morsel in cookies.values())
        launcher = psutil.Process(server.pid)
        child_processes = launcher.children()
        process = child_processes[0] if child_processes else launcher
        baseline = peak = process.memory_info().rss
        expected_digest = sha256()
        size = len(CHUNK) * CHUNKS

        with closing(HTTPConnection("127.0.0.1", port, timeout=30)) as connection:
            connection.putrequest("POST", "/upload?name=large.bin")
            connection.putheader("Cookie", cookie)
            connection.putheader("Content-Type", "application/octet-stream")
            connection.putheader("Content-Length", str(size))
            connection.putheader("X-Upload-Mode", "raw")
            connection.putheader("X-Upload-Notice", "none")
            connection.putheader("X-CSRF-Token", token)
            connection.endheaders()
            for _ in range(CHUNKS):
                connection.send(CHUNK)
                expected_digest.update(CHUNK)
                peak = max(peak, process.memory_info().rss)
            response = connection.getresponse()
            self.assertEqual(response.status, 201, response.read())
        self.assertNotIn(b"File uploaded.", request("/files")[1])

        with closing(HTTPConnection("127.0.0.1", port, timeout=30)) as connection:
            connection.request("POST", "/upload?name=small.txt", b"batch member", {
                "Cookie": cookie, "Content-Type": "application/octet-stream",
                "X-Upload-Mode": "raw", "X-Upload-Notice": "multiple", "X-CSRF-Token": token,
            })
            response = connection.getresponse()
            self.assertEqual(response.status, 201, response.read())
            cookies.load(response.getheader("Set-Cookie"))
        self.assertIn(b"Files uploaded.", request("/files")[1])
        self.assertEqual(request("/files/download/small.txt"), (200, b"batch member"))

        with closing(HTTPConnection("127.0.0.1", port, timeout=30)) as connection:
            connection.request("GET", "/files/download/large.bin", headers={"Cookie": cookie})
            response = connection.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(int(response.getheader("Content-Length")), size)
            actual_digest = sha256()
            while chunk := response.read(1024 * 1024):
                actual_digest.update(chunk)
                peak = max(peak, process.memory_info().rss)
        self.assertEqual(actual_digest.digest(), expected_digest.digest())
        print(f"HTTP round trip: {size / 1024**2:.0f} MiB, sampled server RSS increase {(peak - baseline) / 1024**2:.1f} MiB")
