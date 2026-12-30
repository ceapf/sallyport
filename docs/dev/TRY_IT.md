# Try it: a scripted session, by hand

This walks through `sallyd` running a session whose model is a script instead of an LLM. Each
turn of the script is one step you ask for with `sally session drive`. The tool calls a turn
names go through the same policy, approvals and audit entries as a harness's calls would. The
script is data: it can name calls and say things, nothing more.

Everything below runs on Linux or WSL2 with rootless Podman 4.9 or newer and cgroup v2. Paths
use `~`; `<id>`, `<digest>` and `<hash>` stand for values your run prints.

## 1. Build and check the host

From the repository root:

```sh
cargo build -p sallyd -p sally-cli -p sally-keys
export PATH="$PWD/target/debug:$PATH"
sally doctor
```

Every line of `sally doctor` should read `PASS`. A `FAIL` names what to fix first.

On WSL, a version from before January 2027 could leave memory dumps of crashed programs in the
Windows folder `AppData/Local/Temp/wsl-crashes`. They can hold what a session worked on. Delete
them.

## 2. An image for the workspace

`sallyd` takes its bundled workspace image from `images.lock` in its data home, which the image
build installs (#88). Without one, a manifest must name an image by digest.
Use the developer test image the container tests build. It is **not a product image**: it
carries the red-team probe and an entry that idles.

```sh
podman pull docker.io/library/alpine@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc
cargo test -q -p sallyd --test session rt_drv_01
podman images --format '{{.Repository}}:{{.Tag}} {{.Digest}}' | grep sallyport-test:local
```

The test, run on its own (not through `scripts/test-run.sh`), builds
`localhost/sallyport-test:local-<hash>`, which is kept for later runs. The last command prints
its digest, `sha256:<digest>`.

## 3. Start the daemon

In a terminal of its own (terminal 1):

```sh
sallyd
```

It logs to stderr and serves `control.sock` under `$XDG_RUNTIME_DIR/sallyport/`. Ctrl-C stops it
and every session.

## 4. A manifest and a script

Make a folder for the session to work in, and two files anywhere, say in `~/try-it/`:

```sh
mkdir -p ~/code/try-it ~/try-it
```

`~/try-it/m.yaml`, with your digest:

```yaml
apiVersion: sallyport/v1
kind: Manifest
name: try-it
runtime:
  image: localhost/sallyport-test@sha256:<digest>
model:
  ref: any
filesystem:
  mounts:
    - host: "~/code/try-it"
      guest: /workspace/p
      mode: rw
tools:
  builtin: [fs_list, shell]
  shell: approve
```

`~/try-it/s.jsonl`, one turn per line:

```json
{"tool_calls":[{"name":"fs_list","arguments":{"path":"/workspace/p"}}]}
{"tool_calls":[{"name":"shell","arguments":{"cmd":["touch","/workspace/p/hello"],"cwd":"/workspace/p"}}]}
{"content":"done: made /workspace/p/hello"}
```

A line is a `content` message, a `tool_calls` list (at most 8 calls) or `{"fail":true}`. A
driven script ends at its first `content` or `fail` line; one with lines after it is refused.

Read what the manifest allows before you start anything:

```sh
cd ~/try-it
sally manifest summary m.yaml
```

It names the folder, says shell commands need your approval and that there is no network.
Its last line is `sha256 <hex>`, the hash of the text it read.

Every launch from a manifest needs your consent. In a terminal, `sally session start` and
`sally sandbox run` print the summary again, then a `Recap:` line with how many lines are above
it and what the manifest grants in numbers, and ask
`Start a session with this manifest? Type yes to start:`; type `yes` (each launch below asks).
Off a terminal (input piped in, a script) pass `--accept-manifest <hex>` with that hash
instead; a hash of any other text refuses. Never use a hash that came with a manifest.

## 5. Drive it with nobody to approve

```sh
sally session start m.yaml --script s.jsonl
```

```text
<id>  running  try-it  sp-ws-<id>  scripted, driven, 3 turns, sha256 <hash>
```

The hash is `sallyd`'s SHA-256 of the script it parsed: `sha256sum s.jsonl` prints the same.

```sh
sally session drive <id>
```

```text
turn 1: call
  | fs_list -> {"entries":[],"path":"/workspace/p","truncated":false,"unlisted"
  : :0}
turn 2: call
  | shell -> denied: no-approver
turn 3: model says:
  | done: made /workspace/p/hello
```

The rows with a mark are what the script says and what a tool gave. A row that would be longer than
the terminal goes on in the next one, which has `  : ` before it. Off a terminal each turn is one
line, with no mark.

Nobody was watching for prompts, so the shell call was denied and `~/code/try-it` is still
empty. Turn 3 says otherwise: a model's message is only text. Stop the session:

```sh
sally session stop <id>
```

## 6. Drive it with an approver

In a second terminal (terminal 2), start the approver. It reads answers from the terminal only,
never from a pipe:

```sh
sally approve
```

In your first shell, start a fresh session (each session's script runs once) and drive it:

```sh
sally session start m.yaml --script s.jsonl
sally session drive <id>
```

Turn 2 waits. Terminal 2 shows the exact command and asks:

```text
approval ap-<…> (session <id>, call 1)
  action:
  | run ["touch" "/workspace/p/hello"] in "/workspace/p"
  digest: <…>
approve, deny or deny-all?
```

Type `approve`. The drive goes on:

```text
turn 2: call
  | shell -> {"exit":0,"killed":null,"stderr":"","stderr_cut":false,"stdout":""
  : ,"stdout_cut":false}
turn 3: model says:
  | done: made /workspace/p/hello
```

`ls ~/code/try-it` now shows `hello`. Answer `deny` instead and turn 2 reads
`shell -> denied: denied`, and nothing is made.

The terminal that runs `sally session drive` never asks you anything: anything there that looks
like a prompt is the script's text, escaped.

## 7. Read the audit trail

```sh
sally session list
sally session stop <id>
sally audit tail -n 16
sally audit verify
```

The session's entries for the call are actor `driver`, never `harness`: `drive.turn`,
`rpc.request`, `tool.pending`, `tool.run`; the approval is `user`. An entry can hold what a sandbox
chose, so on a terminal `sally audit tail` prints each on marked rows. A turn's entry holds the
message's size and a value under the session's key, never its text or its plain hash.
`sally audit verify` checks the whole hash chain. Logs from before entries used that key hold
plain hashes, which can confirm a guess of a short content: do not give them away.

## 8. Line mode: run one command

`sally sandbox run` starts a session of a manifest, runs one command in its workspace, relays
its output to you (and with `--stdin` your stdin to it), then stops the session. No script and no approver are
involved: you typed the command. The session lives as long as the connection: Ctrl-C, or a
closed terminal, kills the command and stops the session (reason `disconnect`).

```sh
cd ~/try-it
sally sandbox run --manifest m.yaml -- sh -c 'echo hi; ls /workspace/p'
echo "exit: $?"
```

```text
  | hi
  | hello
exit: 0
```

On a terminal each row of the command's output has the mark `  | ` before it, and none of `sally`'s
own lines has. Nothing is started when the output would go to a terminal that tells a width under 40
columns.

With `--stdin`, stdin reaches the command as UTF-8 text; without it the command's stdin is empty.
Its exit code is yours. Piped input is not a
terminal, so this launch takes the hash `sally manifest summary m.yaml` printed. Read the summary
first, and never compute the hash in the line that launches: that accepts a text unread.

```sh
printf 'one\ntwo\n' | sally sandbox run --stdin --manifest m.yaml --accept-manifest <hex> -- sh -c 'cat; exit 3'
echo "exit: $?"
```

```text
  | one
  | two
exit: 3
```

Output is shown as printable ASCII and newlines: an escape sequence the sandbox prints cannot
colour, retitle, link or rewrite your terminal.

```sh
sally sandbox run --manifest m.yaml -- printf '\033[31mred\033]52;c;eA==\007\r\n'
```

```text
  | \x1b[31mred\x1b]52;c;eA==\x07\x0d
```

A marked row that looks like a prompt, or like a `sally:` line, is the command's output. Off a
terminal nothing is marked. What is typed there while a row is open does not take the mark away: the
row is drawn again before more of it comes, over what was typed, so after Enter it can show twice. A
row can lack the mark where something is typed or written there while the row itself is being
written, on a terminal made narrower, on one that tells a greater width than it has, and on one that
does not tell its width and has under 40 columns (THREAT_MODEL §6). The exit status and
`sally audit tail` are what to trust: the session's log holds `sandbox.exec` (the command, actor
`user`) and `sandbox.exec_result` (how it ended and the byte counts, never the bytes). A command that
`sallyd` killed exits 137 with one `sally: the command was killed: …` line. Stdin that is not UTF-8
ends the run (`sally: stdin is not UTF-8 text; the command was ended`). There is no terminal mode yet
(`--tty` is refused as an unknown flag).

## 9. A task for an agent

`sally run` gives a task to the agent harness, with a model of the library. It needs the images of
the workspace, the harness and the engine, which are built and installed on your machine. `sallyd`
has to have run once before the install, and reads what was installed at its next start:

```sh
make images
make images-install
```

Stop `sallyd` in terminal 1 with Ctrl-C and start it again. Then put a model you have as a `.gguf`
file into the library, and make the folder that the example manifest works in:

```sh
sally models import ~/models/<file>.gguf
sally models list
mkdir ~/sallyport-demo
```

Start the approver first, in terminal 2. While none runs, each request is denied at once:

```sh
sally approve
```

Then, in your first shell, from the repository root:

```sh
sally manifest summary manifests/examples/demo.yaml
sally run --manifest manifests/examples/demo.yaml --model <name> "Write a short poem into poem.txt"
echo "exit: $?"
```

It shows what the manifest grants, the model with its SHA-256 and that of its chat templates, and
asks for a `yes`. What the harness prints comes on marked rows, as in section 8. Each command that
the model asks for waits in terminal 2 until you answer it there. The run ends with how the harness
ended and with what it staged. This is an example of the form; a real model may do the task in other
steps, or not at all:

```text
sally: the harness reported that it is done (session <id>)
sally: staged changes:
  | written mounts[0] poem.txt
exit: 0
```

`~/sallyport-demo` itself is unchanged: the mount is `staged`, and no command applies the changes
yet. Exit 0 says that the harness reported it finished, not that the task was done, nor that it was
done well.

Off a terminal nothing is marked, so a line there that reads as `sally`'s own may be the harness's:
trust the exit status and `sally session changes <id>`. A run off a terminal takes `--accept-manifest`
with the value that `sally manifest summary <file> --model <name>` prints last. It is over the
manifest and the model, so it is not the hash of section 8. Read the summary, then copy the value:
never compute it in the line that launches, and never use one that came with a manifest.

### Keep the conversation

A run can keep all that its model was sent and said, locked for a key of yours. Make the key pair
once, with a long passphrase; the new file is the only thing that opens a recording:

```sh
sally recording setup ~/recordings.key
```

Then, in a copy of the example manifest, add the `record` line to the `audit` block that it has (a
second `audit` block is refused), and run the copy as above:

```yaml
audit:
  level: full
  record: conversation
```

The audit log and the staged files are not locked. When the run has ended, check the recording
against the audit log, which needs no key, and read it:

```sh
sally recording verify <id>
sally recording show <id> --key ~/recordings.key
```

```text
session <id>: 4 frames, each whole and in its place
fits the log, not proven against someone with your account
```

`show` needs `sallyd` and no live session; start none meanwhile. Every character that is not plain
text is shown as an escape, line ends too. Keep the key file off this computer afterwards:
`show --file` reads a recording that you took elsewhere.

## 10. What is refused

```sh
sally session start m.yaml                  # no script: an ordinary session
sally session drive <id>                    # sally: refused: not-driven
sally session stop <id>
printf '{"content":"hi"}\n{"fail":true}\n' > dead.jsonl
sally session start m.yaml --script dead.jsonl
# sally: refused: script-invalid: model.script turn 2: follows a content or fail turn, ...
```

A second connection cannot drive a session another one drives (`driver-busy`), and once the
driving connection has closed nobody can (`driver-gone`). The driving connection is never an
approver: `approvals.decide` on it is refused `driver-seat`.

## 11. Clean up

Ctrl-C in terminal 1 stops `sallyd`. Remove `~/code/try-it`, `~/try-it` and `~/sallyport-demo` when
you are done.
The test image stays cached; `podman image rm localhost/sallyport-test:local-<hash>` removes it.
