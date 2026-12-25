"""A stand-in for the broker's model socket, as the harness meets it through the relay: HTTP on a
loopback port of its own for the length of one test.

It answers `POST /v1/chat/completions` from a list of scripted replies, one each, keeps every
request it was sent, and refuses a member the broker's chat check would refuse, or a text that is
none. The names it allows are read from that check's own source, so the two cannot drift apart.
"""

from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

BODY_RS = Path(__file__).resolve().parents[3] / "crates/sallyd/src/llm/body.rs"


def allowed(name: str) -> frozenset[str]:
    """The strings of the constant `name` in the broker's chat check."""
    found = re.search(rf"const {name}: \[&str; (\d+)\] = \[(.*?)\];", BODY_RS.read_text(), re.S)
    assert found, f"no {name} in {BODY_RS}"
    names = re.findall(r'"([^"]+)"', found[2])
    assert len(names) == int(found[1]), f"{name}: {names}"
    return frozenset(names)


TOP = allowed("TOP")
MESSAGE = allowed("MESSAGE")
FUNCTION = frozenset({"name", "description", "parameters", "strict"})


def unknown(body: dict[str, Any]) -> str | None:
    """The first member the broker's check would refuse, or None. Stricter than that check in one
    thing: a message without text is refused here unless it is a turn with calls."""

    def beyond(at: str, value: dict[str, Any], names: frozenset[str]) -> str | None:
        return next((f"{at}{key}" for key in value if key not in names), None)

    def not_text(at: str, value: dict[str, Any], *names: str) -> str | None:
        return next((f"{at}{n}" for n in names if not isinstance(value.get(n), str)), None)

    found = [beyond("", body, TOP)]
    for i, message in enumerate(body["messages"]):
        found.append(beyond(f"messages[{i}].", message, MESSAGE))
        # Only a turn with calls may be without text.
        if not (message.get("tool_calls") and message.get("content") is None):
            found.append(not_text(f"messages[{i}].", message, "content"))
        if message["role"] == "tool":
            found.append(not_text(f"messages[{i}].", message, "tool_call_id"))
        if message["role"] != "assistant" and "tool_calls" in message:
            found.append(f"messages[{i}].tool_calls")
        if message["role"] != "tool" and "tool_call_id" in message:
            found.append(f"messages[{i}].tool_call_id")
        for call in message.get("tool_calls", []):
            at = f"messages[{i}].tool_calls."
            found.append(beyond(at, call, frozenset({"id", "type", "function"})))
            found.append(beyond(at, call["function"], frozenset({"name", "arguments"})))
            found.append(not_text(at, call, "id", "type"))
            found.append(not_text(at, call["function"], "name", "arguments"))
    for tool in body.get("tools", []):
        found.append(beyond("tools.", tool, frozenset({"type", "function"})))
        found.append(beyond("tools.function.", tool["function"], FUNCTION))
    return next((f for f in found if f), None)


@dataclass(frozen=True)
class Refuse:
    """A reply that is an HTTP error with the broker's error body."""

    status: int
    code: str


@dataclass(frozen=True)
class Drop:
    """The connection ends with no reply."""


def says(text: str | None, *calls: tuple[str, str], finish: str | None = None) -> dict[str, Any]:
    """A whole reply: `text`, and one tool call for each (name, arguments as text).

    It carries members the broker's check would refuse from a client that sends them back.
    """
    message: dict[str, Any] = {
        "role": "assistant",
        "content": text,
        "refusal": None,
        "annotations": [],
        "reasoning_content": "thinking",
    }
    if calls:
        message["tool_calls"] = [
            {"id": f"call-{i}", "type": "function", "function": {"name": n, "arguments": a}}
            for i, (n, a) in enumerate(calls)
        ]
    reason = finish or ("tool_calls" if calls else "stop")
    return {
        "id": "chat-1",
        "object": "chat.completion",
        "created": 0,
        "model": "scripted",
        "choices": [{"index": 0, "message": message, "finish_reason": reason, "logprobs": None}],
    }


Reply = dict[str, Any] | Refuse | Drop


@dataclass
class FakeModel:
    """The server. The last scripted reply is given again to every request after it."""

    replies: list[Reply]
    requests: list[dict[str, Any]] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)
    # Seconds the client waits for each reply, as the stock client says it in a header.
    read_limits: list[str | None] = field(default_factory=list)

    def __enter__(self) -> FakeModel:
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                fake.answer(self)

            def log_message(self, format: str, *args: Any) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_: object) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join()

    @property
    def url(self) -> str:
        """The value of OPENAI_BASE_URL."""
        return f"http://127.0.0.1:{self._server.server_address[1]}/v1"

    def answer(self, http: BaseHTTPRequestHandler) -> None:
        """Keeps the request, then gives the next reply."""
        body = json.loads(http.rfile.read(int(http.headers["Content-Length"])))
        self.requests.append({"path": http.path, **body})
        self.read_limits.append(http.headers["x-stainless-read-timeout"])
        reply = self.replies[min(len(self.requests), len(self.replies)) - 1]
        if bad := unknown(body):
            self.refused.append(bad)
            reply = Refuse(400, "unknown-field")
        match reply:
            case Drop():
                http.close_connection = True
                return
            case Refuse(status, code):
                error = {"message": code, "type": "server_error", "code": code, "param": None}
                self.send(http, status, {"error": error})
            case _:
                self.send(http, 200, reply)

    @staticmethod
    def send(http: BaseHTTPRequestHandler, status: int, value: dict[str, Any]) -> None:
        """One JSON response."""
        data = json.dumps(value).encode()
        http.send_response(status)
        http.send_header("Content-Type", "application/json")
        http.send_header("Content-Length", str(len(data)))
        http.end_headers()
        http.wfile.write(data)
