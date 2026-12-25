"""A stand-in for the relay's stdio mode with the broker's tool server behind it: one JSON-RPC
message a line, on the standard library alone.

It takes the arguments the relay takes, and no others. What it does is in `fake.json` beside it:
`log`, a file each line it reads is appended to; `seconds`; and `mode`, how it answers a tool call:
`ok`, `denied` (a result marked as an error), `error` (a JSON-RPC error), `text` (the text in
`text`), `gone` (it ends instead), `slow` (after `seconds`, in which nothing may arrive and its
input must stay open), or `none` (it lists no tool).
"""

import json
import select
import sys
from pathlib import Path
from typing import Any

ARGUMENTS = ["--stdio", "/run/sallyport/agent.sock"]
SCHEMA = {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}
TOOL = {"name": "fs_read", "description": "Reads a file.", "inputSchema": SCHEMA}
ABOUT = {"capabilities": {"tools": {}}, "serverInfo": {"name": "fake", "version": "1"}}


def result(text: str, *, error: bool = False) -> dict[str, Any]:
    """A tool result with one text part."""
    return {"result": {"content": [{"type": "text", "text": text}], "isError": error}}


def called(fake: dict[str, Any]) -> dict[str, Any]:
    """The members of the answer to one tool call."""
    match fake["mode"]:
        case "gone":
            sys.exit(0)
        case "error":
            return {"error": {"code": -32000, "message": "too-many-in-flight"}}
        case "denied":
            return result("denied: tool_not_granted", error=True)
        case "text":
            return result(fake["text"])
        case "slow":
            # A cancel would be a line here, and a client that gave up an input at its end.
            if select.select([sys.stdin], [], [], fake["seconds"])[0]:
                sys.exit("the client did not wait")
    return result("the file's text")


def answer(message: dict[str, Any], fake: dict[str, Any]) -> dict[str, Any]:
    """The members of the answer to one request."""
    match message["method"]:
        case "initialize":
            version = message["params"]["protocolVersion"]
            return {"result": {"protocolVersion": version, **ABOUT}}
        case "tools/list":
            return {"result": {"tools": [] if fake["mode"] == "none" else [TOOL]}}
        case "tools/call":
            return called(fake)
    return {"error": {"code": -32601, "message": "method not found"}}


def main() -> None:
    """Answers until the input ends."""
    if sys.argv[1:] != ARGUMENTS:
        sys.exit(f"the relay was started with {sys.argv[1:]}")
    fake = json.loads(Path(__file__).with_name("fake.json").read_text())
    for line in sys.stdin:
        with Path(fake["log"]).open("a", encoding="utf-8") as out:
            out.write(line)
        message = json.loads(line)
        if "id" in message:
            reply = {"jsonrpc": "2.0", "id": message["id"], **answer(message, fake)}
            print(json.dumps(reply), flush=True)


if __name__ == "__main__":
    main()
