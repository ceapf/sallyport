"""Runs the built engine with options that name a remote model, against a web server on this
container's own loopback (the container has no other network): three options without and with
--offline, an https address without it, and a Docker model, which names no address of this
server, with it. Prints one JSON object a run: the case, whether --offline was given, the engine's
exit status, or null when it had to be stopped, how many connections the server accepted during
the run, and the engine's output. The server answers 404 to everything. Run by
tests/engine_image.rs."""

import http.client
import http.server
import json
import os
import shutil
import subprocess
import threading

ENGINE = "/opt/test/llama-server"
HOME = "/tmp/engine"
LIMIT_SECONDS = 20


class Server(http.server.ThreadingHTTPServer):
    accepted = 0

    def get_request(self):
        pair = super().get_request()
        self.accepted += 1
        return pair


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_error(404)

    do_HEAD = do_POST = do_GET

    def log_message(self, format, *args):
        pass


def accepted(server):
    """The connections accepted so far. Connections are accepted in the order they came, so the
    answer to one of our own, left out of the count, shows that every earlier one was counted."""
    own = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=LIMIT_SECONDS)
    own.request("GET", "/")
    own.getresponse().read()
    own.close()
    server.accepted -= 1
    return server.accepted


def run(name, arguments, offline, server, endpoint):
    shutil.rmtree(HOME, ignore_errors=True)
    os.makedirs(HOME)
    before = accepted(server)
    command = [ENGINE, "--host", f"{HOME}/infer.sock", *arguments]
    if offline:
        command.append("--offline")
    try:
        ended = subprocess.run(
            command,
            env={"PATH": "/usr/bin:/bin", "HOME": HOME, "HF_ENDPOINT": endpoint},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=LIMIT_SECONDS,
            check=False,
        )
        status, output = ended.returncode, ended.stdout
    except subprocess.TimeoutExpired as stopped:
        status, output = None, stopped.stdout or b""
    print(
        json.dumps(
            {
                "case": name,
                "offline": offline,
                "status": status,
                "connections": accepted(server) - before,
                "output": output.decode(errors="replace")[-4096:],
            }
        ),
        flush=True,
    )


def main():
    server = Server(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    here = f"127.0.0.1:{server.server_port}"
    plain = f"http://{here}"
    model = f"{HOME}/model.gguf"
    for name, arguments in [
        ("model-url", ["-m", model, "--model-url", f"{plain}/model.gguf"]),
        ("hf-repo", ["--hf-repo", "user/model:Q4_0"]),
        ("mmproj-url", ["-m", model, "--mmproj-url", f"{plain}/mmproj.gguf"]),
    ]:
        for offline in (False, True):
            run(name, arguments, offline, server, plain)
    over_tls = ["-m", model, "--model-url", f"https://{here}/model.gguf"]
    run("https model-url", over_tls, False, server, plain)
    run("docker-repo", ["--docker-repo", "ai/model:latest"], True, server, plain)


main()
