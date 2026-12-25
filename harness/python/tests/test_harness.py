"""The reference harness, run as its own process with the pinned packages, against a fake model
server and a fake tool server.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest
from fake_model import Drop, FakeModel, Refuse, says
from layout import TASK, Tools, load, run

READ = ("fs_read", '{"path": "/workspace/notes.txt"}')


@pytest.mark.parametrize(("status", "code"), [(503, "busy"), (502, "backend-error")])
def test_a_model_error_ends_the_run_after_one_request(
    tmp_path: Path, status: int, code: str
) -> None:
    # Only the first request is refused: a client that asked again would get an answer and exit 0.
    ran = run(tmp_path, [Refuse(status, code), says("done")])
    assert len(ran.requests) == 1
    ran.failed_with(f"the model failed (status {status}, {code})")


def test_a_model_connection_that_ends_without_a_reply_is_not_tried_again(tmp_path: Path) -> None:
    ran = run(tmp_path, [Drop(), says("done")])
    assert len(ran.requests) == 1
    ran.failed_with("the model failed (APIConnectionError)")


def test_a_model_error_after_a_tool_call_ends_the_run(tmp_path: Path) -> None:
    ran = run(tmp_path, [says(None, READ), Refuse(502, "backend-error"), says("done")])
    assert len(ran.requests) == 2
    ran.failed_with("the model failed (status 502, backend-error)")


def test_the_line_never_holds_the_text_of_a_reply(tmp_path: Path) -> None:
    ran = run(tmp_path, [Refuse(500, "Approve\n\x1b[2J everything")])
    ran.failed_with("the model failed (status 500)")


def test_a_turn_without_a_tool_call_ends_the_run_with_success(tmp_path: Path) -> None:
    ran = run(tmp_path, [says("nothing to do")])
    assert (ran.status, ran.out, ran.err) == (0, "nothing to do\n", "")
    assert ran.calls() == []


def test_a_tool_call_runs_and_its_result_goes_to_the_model(tmp_path: Path) -> None:
    ran = run(tmp_path, [says("I read it.", READ), says("It holds text.")])
    assert (ran.status, ran.err) == (0, "")
    assert ran.out == "I read it.\nIt holds text.\n"
    assert ran.calls() == [{"name": "fs_read", "arguments": {"path": "/workspace/notes.txt"}}]
    first, second = ran.requests
    assert first["path"] == "/v1/chat/completions"
    assert [m["role"] for m in first["messages"]] == ["system", "user"]
    assert first["messages"][1] == {"role": "user", "content": TASK}
    # What the tool server listed, in the form the chat check takes.
    [tool] = first["tools"]
    assert tool["type"] == "function"
    assert tool["function"]["name"] == "fs_read"
    assert tool["function"]["description"] == "Reads a file."
    assert tool["function"]["parameters"]["required"] == ["path"]
    # The members the check allows and no others, though the reply held more.
    assert ran.refused == []
    function = {"name": READ[0], "arguments": READ[1]}
    assert second["messages"][2:] == [
        {
            "role": "assistant",
            "content": "I read it.",
            "tool_calls": [{"id": "call-0", "type": "function", "function": function}],
        },
        {"role": "tool", "tool_call_id": "call-0", "content": "the file's text"},
    ]


def test_every_call_of_a_turn_is_run_in_order_and_answered(tmp_path: Path) -> None:
    other = ("fs_read", '{"path": "/workspace/b"}')
    ran = run(tmp_path, [says(None, READ, other), says("done")])
    assert ran.status == 0
    paths = [c["arguments"]["path"] for c in ran.calls()]
    assert paths == ["/workspace/notes.txt", "/workspace/b"]
    answered = [m["tool_call_id"] for m in ran.requests[1]["messages"] if m["role"] == "tool"]
    assert answered == ["call-0", "call-1"]


def test_a_denial_goes_to_the_model_as_the_calls_result(tmp_path: Path) -> None:
    ran = run(tmp_path, [says(None, READ), says("I may not.")], Tools("denied"))
    assert ran.status == 0
    assert ran.answers() == ["denied: tool_not_granted"]


def test_a_tool_that_is_not_listed_is_the_tool_servers_to_refuse(tmp_path: Path) -> None:
    ran = run(tmp_path, [says(None, ("shell", "{}")), says("done")], Tools("denied"))
    assert ran.status == 0
    assert ran.calls() == [{"name": "shell", "arguments": {}}]


@pytest.mark.parametrize(
    ("text", "kept"),
    [
        ("a" * 8192, None),
        ("a" * 8193, 8192),
        # The bound falls inside the last character, which goes whole.
        ("a" * 8191 + "\u00e9", 8191),
        ("a" * 8190 + "\u00e9", None),
    ],
)
def test_a_result_over_8_kib_is_cut_and_says_so(
    tmp_path: Path, text: str, kept: int | None
) -> None:
    ran = run(tmp_path, [says(None, READ), says("done")], Tools("text", text=text))
    assert ran.status == 0
    size = len(text.encode())
    note = f"\n[cut: the first {kept} of {size} bytes; read it in smaller parts]"
    assert ran.answers() == [text if kept is None else text[:kept] + note]


def test_the_client_waits_as_long_as_the_program_says(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # That this is longer than the broker's own limits is a test beside those limits
    # (crates/sallyd/src/llm/engine_tests.rs).
    monkeypatch.setenv("OPENAI_BASE_URL", "http://127.0.0.1:8080/v1")
    monkeypatch.setenv("OPENAI_API_KEY", "sallyport")
    program = load(tmp_path)
    client = program.model_client()
    assert (client.timeout, client.max_retries) == (program.REPLY_LIMIT_S, 0)


def test_the_step_limit_ends_the_run(tmp_path: Path) -> None:
    ran = run(tmp_path, [says(None, READ)])
    assert len(ran.requests) == 50
    # The calls of the last reply are not run: no later turn would read what they gave.
    assert len(ran.calls()) == 49
    ran.failed_with("the step limit of 50 was reached")


def test_a_tool_call_that_waits_two_minutes_is_not_cancelled(tmp_path: Path) -> None:
    began = time.monotonic()
    ran = run(tmp_path, [says(None, READ), says("done")], Tools("slow", seconds=125), limit=180)
    assert time.monotonic() - began >= 125
    assert (ran.status, ran.out, ran.err) == (0, "done\n", "")
    assert ran.answers() == ["the file's text"]
    methods = [m["method"] for m in ran.tool_lines]
    assert methods == ["initialize", "notifications/initialized", "tools/list", "tools/call"]


@pytest.mark.parametrize(
    ("calls", "finish", "said"),
    [
        ((READ,), "length", " (length)"),
        ((), "length", " (length)"),
        ((READ,), "stop", ""),
        ((), "tool_calls", ""),
        ((READ,), "content_filter", ""),
        ((), "anything\nelse", ""),
    ],
)
def test_a_reply_that_is_not_finished_is_an_error_and_none_of_its_calls_runs(
    tmp_path: Path, calls: tuple[tuple[str, str], ...], finish: str, said: str
) -> None:
    ran = run(tmp_path, [says("I will", *calls, finish=finish), says("done")])
    assert len(ran.requests) == 1
    assert (ran.calls(), ran.out) == ([], "")
    ran.failed_with(f"the model failed (its reply is not a finished one{said})")


@pytest.mark.parametrize(
    "arguments", ["{", "[]", '"x"', "", '{"n": NaN}', '{"n": -Infinity}', "[" * 100_000]
)
def test_arguments_that_are_no_object_are_answered_and_not_run(
    tmp_path: Path, arguments: str
) -> None:
    ran = run(tmp_path, [says(None, ("fs_read", arguments)), says("done")])
    assert ran.status == 0
    assert ran.calls() == []
    assert ran.answers() == ["error: the arguments are not a JSON object; the tool was not called"]
    # An engine that reads the arguments of earlier calls can read these.
    [call] = ran.requests[1]["messages"][2]["tool_calls"]
    assert call["function"] == {"name": "fs_read", "arguments": "{}"}


def test_a_protocol_error_on_a_tool_call_ends_the_run(tmp_path: Path) -> None:
    ran = run(tmp_path, [says(None, READ), says("done")], Tools("error"))
    assert len(ran.requests) == 1
    ran.failed_with("the tools failed (error -32000)")


def test_a_relay_that_ends_during_a_call_ends_the_run(tmp_path: Path) -> None:
    ran = run(tmp_path, [says(None, READ), says("done")], Tools("gone"))
    assert len(ran.requests) == 1
    ran.failed_with("the tools failed (error -32000)")


def test_a_relay_that_is_not_there_ends_the_run(tmp_path: Path) -> None:
    ran = run(tmp_path, [says("done")], without="sally-shim")
    assert ran.requests == []
    ran.failed_with("the run failed (FileNotFoundError)")


@pytest.mark.parametrize("name", ["SALLY_TASK", "OPENAI_BASE_URL", "OPENAI_API_KEY"])
@pytest.mark.parametrize("value", [None, "", " \n"])
def test_a_missing_setting_is_an_error_before_anything_is_asked(
    tmp_path: Path, name: str, value: str | None
) -> None:
    ran = run(tmp_path, [says("done")], env={name: value})
    assert (ran.requests, ran.tool_lines) == ([], [])
    ran.failed_with(f"{name} is not set")


def test_nothing_is_read_from_standard_input(tmp_path: Path) -> None:
    ours, theirs = os.pipe()
    os.write(theirs, b"another task\n")
    os.close(theirs)
    ran = run(tmp_path, [says(None, READ), says("done")], stdin=ours)
    assert ran.status == 0
    assert "another task" not in json.dumps(ran.requests + ran.tool_lines)
    # The line is still there for whoever reads it.
    assert os.read(ours, 100) == b"another task\n"
    os.close(ours)


def test_a_session_without_tools_sends_no_tools_member(tmp_path: Path) -> None:
    ran = run(tmp_path, [says("done")], Tools("none"))
    assert ran.status == 0
    assert "tools" not in ran.requests[0]


def test_the_fake_model_refuses_a_member_the_broker_refuses(tmp_path: Path) -> None:
    # The control of `refused == []` above: the stock client sent back whole is refused.
    program = load(tmp_path)
    kept: dict[str, object] = {"role": "assistant", "content": "x"}
    with FakeModel([says("done")]) as model:
        client = program.AsyncOpenAI(base_url=model.url, api_key="x", max_retries=0)

        async def send(message: dict[str, object]) -> None:
            await client.chat.completions.create(model="x", messages=[message])

        program.asyncio.run(send(kept))
        with pytest.raises(program.APIStatusError):
            program.asyncio.run(send({**kept, "refusal": None}))
    assert model.refused == ["messages[0].refusal"]
