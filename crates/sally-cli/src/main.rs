//! `sally`: parse the arguments, run one command, exit with its code. Everything else is in the
//! library, where it is tested.
#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::io::{BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use sally_cli::approve::{Size, Tty, on_terminal, terminal_size};
use sally_cli::client::{Client, Error, socket_path};
use sally_cli::commands::{self, Out, failed};
use sally_cli::given::Given;
use sally_cli::marked::{Sink, SizeOf};
use sally_cli::stdio;
use sally_cli::streams::Sizes;
use sally_cli::{
    EXIT_FAILED, EXIT_OK, EXIT_REFUSED, agent, chat, clean, consent, doctor, drill, drive, local,
    models, recording, run, secrets, usage,
};
use sally_core::paths::Paths;

#[path = "main/recorded.rs"]
mod recorded;

/// Talk to `sallyd`: start, list and stop sessions, see what they staged, answer approvals.
/// Doctor, manifest, audit and secrets commands run here, without `sallyd` (`manifest summary
/// --model` asks it for the model).
#[derive(Parser)]
#[command(name = "sally", version)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Sessions.
    Session {
        #[command(subcommand)]
        cmd: SessionCmd,
    },
    /// Run commands in a sandbox.
    Sandbox {
        #[command(subcommand)]
        cmd: SandboxCmd,
    },
    /// List the prompts waiting for an answer.
    Approvals,
    /// Answer prompts as they come, on this terminal.
    Approve,
    /// Check this host's facts (no container, no network). Exit 1 when a check fails, 2 when
    /// a fact could not be read.
    Doctor,
    /// Check a manifest here (sallyd checks again when a session starts).
    Manifest {
        #[command(subcommand)]
        cmd: ManifestCmd,
    },
    /// The audit log.
    Audit {
        #[command(subcommand)]
        cmd: AuditCmd,
    },
    /// The secrets store. Values are read from stdin or a prompt, never from arguments.
    Secrets {
        #[command(subcommand)]
        cmd: SecretsCmd,
    },
    /// Recording a session's conversation: the key for it, and the commands that check and show a
    /// recording. A `sally run` is recorded when its manifest has `audit.record: conversation`.
    Recording {
        #[command(subcommand)]
        cmd: recorded::RecordingCmd,
    },
    /// The model library.
    Models {
        #[command(subcommand)]
        cmd: ModelsCmd,
    },
    /// Give a task to a harness with a model of the library, in a new session of a manifest.
    /// Approvals are answered in another terminal, never here: start `sally approve` there first,
    /// since while none runs each request is denied at once. The harness's output is shown as it
    /// comes. On a terminal each row is printed with a mark before it, and sally's own lines begin
    /// with none. A row can lack the mark where something is typed or written there while the row
    /// itself is being written, on a terminal made narrower, on one that tells a greater width than
    /// it has, and on one that does not tell its width and has under 40 columns. Off a terminal
    /// nothing is marked: trust the exit status and `sally session changes`, not the text. Nothing is
    /// started when the output would go to a terminal that tells a width under 40 columns. The run
    /// ends with how the harness ended and what it staged. Exit 0 means that the harness reported it
    /// finished, not that the task was done well. Interrupting this command stops the session. A
    /// paused reader of its output stops it too once the output has backed up for over 10 s.
    Run {
        /// The manifest.
        #[arg(long)]
        manifest: PathBuf,
        /// The model, for a manifest whose model is `any`: its name as `sally models list` shows
        /// it, or its SHA-256.
        #[arg(long)]
        model: Option<String>,
        /// The value `sally manifest summary --model` prints last, over the manifest's text, the
        /// model and its chat templates: the run's consent in place of a typed yes. Off a
        /// terminal, a run needs it. The value says you have read this exact manifest. Never use a
        /// value that came with the manifest, and never compute it in the line that launches. It
        /// covers neither the task nor the key that a recorded run is locked for.
        #[arg(long = "accept-manifest", value_name = "SHA256")]
        accept_manifest: Option<String>,
        /// Read the task from this file instead of the command line: a regular file, not a link or a
        /// pipe, of at most 65536 bytes of UTF-8 text, its last newline included.
        #[arg(long = "task-file", value_name = "FILE")]
        task_file: Option<PathBuf>,
        /// The task. Typed here, it shows in this host's process list until the run ends, and in
        /// the shell's history; `--task-file` keeps it out of both.
        #[arg(required_unless_present = "task_file", conflicts_with = "task_file")]
        task: Option<String>,
    },
    /// Ask a model of the library one prompt, in a session of its own with nothing in it: no
    /// folder, no network, no tool. It asks for consent on this terminal first. Every row of the
    /// reply is printed with a mark before it, and sally's own lines begin with none. A row can lack
    /// the mark where something is typed or written there while the row itself is being written, on a
    /// terminal made narrower, on one that tells a greater width than it has, on one that does not
    /// tell its width and has under 40 columns, and behind a pipe to a terminal, where sally breaks
    /// no long line. Nothing is started when the reply would go to a terminal that tells a width
    /// under 40 columns. The session stops when the reply ends or this command is interrupted.
    Chat {
        /// The model: its name as `sally models list` shows it, or its SHA-256.
        #[arg(long)]
        model: String,
        /// Read the prompt from this file instead of the command line: a regular file, not a link or
        /// a pipe, of at most 65536 bytes of UTF-8 text, its last newline included.
        #[arg(long = "prompt-file", value_name = "FILE")]
        prompt_file: Option<PathBuf>,
        /// The prompt. Typed here, it shows in this host's process list until the chat ends, and in
        /// the shell's history; `--prompt-file` keeps it out of both.
        #[arg(
            required_unless_present = "prompt_file",
            conflicts_with = "prompt_file"
        )]
        prompt: Option<String>,
    },
    /// Try a fixed list of harmless acts in a session of its own, from a script, and report what
    /// stopped each one, and how fast where the log shows it. It makes a new folder,
    /// `~/sallyport-drill`, asks for consent on this terminal, and asks here again about the one act
    /// that needs your yes. What it made is removed at the end; after an interrupted drill, remove
    /// the folder yourself. One act writes up to 128 MiB to the disk, which go with the session; if
    /// sallyd is killed meanwhile, they stay in its state directory. On a disk that is nearly full
    /// they can end your other sessions too. The results come from the audit log and from a look at
    /// the folder. Exit 0 means that no act got through, none was left untried and nothing
    /// else went wrong; it means nothing more.
    Drill {
        /// Print the manifest, the script and the program that it runs, and do nothing else.
        #[arg(long)]
        show: bool,
    },
}

#[derive(Subcommand)]
enum ModelsCmd {
    /// Download one model file of a Hugging Face repository: sallyd fetches it at the
    /// repository's default branch, checks it whole and stores it. One download at a time.
    Pull {
        /// The repository (namespace/name).
        repo: String,
        /// The file's exact path in it (.gguf).
        file: String,
        /// Send the token stored as HF_TOKEN to huggingface.co, for a gated or private
        /// repository. Takes no value: never type a token here.
        #[arg(long)]
        use_hub_token: bool,
    },
    /// Import a model file: sallyd reads it (only reads it), checks it whole and stores a
    /// read-only copy under its SHA-256.
    Import {
        /// The file (.gguf).
        file: PathBuf,
        /// The SHA-256 the file must have (64 lowercase hex digits).
        #[arg(long, value_name = "SHA256")]
        sha256: Option<String>,
    },
    /// List the models.
    List,
    /// Show a model and every chat template it carries, the named ones included.
    Inspect {
        /// The model's SHA-256.
        digest: String,
    },
    /// Remove a model.
    Rm {
        /// The model's SHA-256.
        digest: String,
    },
}

#[derive(Subcommand)]
enum ManifestCmd {
    /// Validate a manifest.
    Validate {
        /// The manifest.
        file: PathBuf,
    },
    /// Summarize a valid manifest in plain English. The last line is what the `--accept-manifest`
    /// of `sally session start` and `sally sandbox run` takes; for `sally run`, give `--model`.
    Summary {
        /// The manifest.
        file: PathBuf,
        /// The model of a `sally run`, by its name or its SHA-256: sallyd is asked for it, and the
        /// last line is the value that `sally run` takes, over the text, the model and its chat
        /// templates. A manifest that asks for a recording has none while no key is configured
        /// (`sally recording setup` makes one).
        #[arg(long)]
        model: Option<String>,
    },
}

#[derive(Subcommand)]
enum AuditCmd {
    /// Check the hash chain. Exit 0 verified, 1 the log failed verification (a log with no
    /// entries, or one entry and no head, fails too, unless --allow-empty), 2 the log could not
    /// be read; treat any non-zero as not verified. A verified log also names the sessions with
    /// no recorded end, which may still be running; that does not change the exit code.
    Verify {
        /// Accept a log that holds no entries (nothing has been written to it yet), or one entry
        /// and no head (the first write did not finish). Without it, a log whose files and head
        /// are gone, or that was cut to its first entry with the head removed, is not verified.
        /// The folder itself must exist (sallyd makes it when it starts); a missing folder is
        /// exit 2 either way.
        #[arg(long)]
        allow_empty: bool,
    },
    /// Print the newest entries (does not verify them).
    Tail {
        /// How many (larger values are cut to 1000).
        #[arg(short = 'n', default_value_t = sally_cli::local::TAIL_DEFAULT)]
        n: usize,
    },
}

#[derive(Subcommand)]
enum SecretsCmd {
    /// Store a secret. The value comes from stdin, or from a prompt that does not echo (up to
    /// 4094 bytes; longer values on stdin). Ctrl-C cancels the prompt; if the terminal is ever
    /// left without echo, `stty echo` turns it back on.
    Set {
        /// The name: 1-64 characters of A-Z, 0-9 and _, starting with a letter.
        name: String,
    },
    /// List the names.
    List,
    /// Remove a secret.
    Rm {
        /// The name.
        name: String,
    },
}

#[derive(Subcommand)]
enum SessionCmd {
    /// Start a session from a manifest file.
    Start {
        /// The manifest.
        manifest: PathBuf,
        /// A model script (JSON Lines, at most 256 KiB): the session is driven by this
        /// terminal's `session drive`, with no harness and no model socket.
        #[arg(long)]
        script: Option<PathBuf>,
        /// The SHA-256 of the manifest's text, as `sally manifest summary` prints it last: the
        /// start's consent in place of a typed yes. Off a terminal, a start needs it. The hash
        /// says you have read this exact manifest. Never use a hash that came with the manifest,
        /// and never compute the hash in the line that launches.
        #[arg(long = "accept-manifest", value_name = "SHA256")]
        accept_manifest: Option<String>,
    },
    /// Run a driven session's script to its end, one turn at a time.
    Drive {
        /// The session id.
        id: String,
    },
    /// List the live sessions.
    List,
    /// Stop a session.
    Stop {
        /// The session id.
        id: String,
    },
    /// List what a session staged (live or stopped).
    Changes {
        /// The session id.
        id: String,
    },
}

#[derive(Subcommand)]
enum SandboxCmd {
    /// Run a command in a new session's workspace, in line mode: its output is shown as
    /// printable ASCII and newlines, its stdin is empty unless `--stdin` is given, and the
    /// session stops when the command ends or this command is interrupted. Exits with the
    /// command's code (137 if it was killed). Approvals are answered in another terminal
    /// (`sally approve`); anything prompt-like here is the command's output. On a terminal each
    /// row of the output is printed with a mark before it. A row can lack the mark where something
    /// is typed or written there while the row itself is being written, on a terminal made narrower,
    /// on one that tells a greater width than it has, and on one that does not tell its width and has
    /// under 40 columns. Off a terminal nothing is marked: the exit status and `sally audit tail` are
    /// what to trust. Nothing is started when the output would go to a terminal that tells a width
    /// under 40 columns. A paused reader gets the command killed once its output has backed up for
    /// over 10 s.
    Run {
        /// The manifest.
        #[arg(long)]
        manifest: PathBuf,
        /// The SHA-256 of the manifest's text, as `sally manifest summary` prints it last: the
        /// run's consent in place of a typed yes. Off a terminal, a run needs it. The hash says
        /// you have read this exact manifest. Never use a hash that came with the manifest, and
        /// never compute the hash in the line that launches.
        #[arg(long = "accept-manifest", value_name = "SHA256")]
        accept_manifest: Option<String>,
        /// Send this terminal's stdin to the command, as UTF-8 text. Without it the command's
        /// stdin is empty (it reads end of input at once), so nothing piped in or typed ahead
        /// reaches the sandbox.
        #[arg(long)]
        stdin: bool,
        /// The command and its arguments, after `--`.
        #[arg(last = true, required = true)]
        argv: Vec<String>,
    },
}

/// The commands that talk to `sallyd`.
enum Remote {
    Session(SessionCmd),
    Sandbox(SandboxCmd),
    Approvals,
    Approve,
    Models(ModelsCmd),
    Chat { model: String, prompt: String },
}

/// Core dumps go off first of all, for every command: it may hold a secret, a prompt or what a
/// session said, and a line that does not parse can have a secret in it too.
fn main() -> ExitCode {
    if let Err(e) = secrets::harden() {
        let _ = writeln!(
            std::io::stderr(),
            "sally: core dumps could not be turned off: {e}"
        );
        return ExitCode::from(EXIT_FAILED);
    }
    let args: Vec<OsString> = std::env::args_os().collect();
    let code = match Cli::try_parse_from(&args) {
        Ok(cli) => {
            let unread = leaves_input_unread(&cli.cmd);
            let code = run(cli.cmd);
            if unread {
                discard_unread();
            }
            code
        }
        Err(e) => parse_failed(&e, &args),
    };
    ExitCode::from(code)
}

/// Whether `cmd` lasts as long as a sandbox does and reads nothing typed meanwhile, but for the
/// answer to its own question. A hidden question (`sally secrets`, `sally recording setup`)
/// discards by itself what it left unread.
fn leaves_input_unread(cmd: &Cmd) -> bool {
    match cmd {
        Cmd::Run { .. } | Cmd::Chat { .. } => true,
        Cmd::Drill { show } => !show,
        Cmd::Sandbox {
            cmd: SandboxCmd::Run { stdin, .. },
        } => !stdin,
        Cmd::Session { .. }
        | Cmd::Approvals
        | Cmd::Approve
        | Cmd::Doctor
        | Cmd::Manifest { .. }
        | Cmd::Audit { .. }
        | Cmd::Secrets { .. }
        | Cmd::Recording { .. }
        | Cmd::Models { .. } => false,
    }
}

/// Discards what waits in this terminal's input: typed during a run, the shell after it would take
/// it for a command. Only for a command that has a terminal and is the one in use there. In another
/// process group the input is somebody else's, and the kernel would stop this process for it.
fn discard_unread() {
    use rustix::termios::{QueueSelector, isatty, tcflush, tcgetpgrp};
    if !(isatty(std::io::stdin()) || isatty(std::io::stdout()) || isatty(std::io::stderr())) {
        return;
    }
    let Ok(tty) = open_tty() else { return };
    if tcgetpgrp(&tty).is_ok_and(|group| group == rustix::process::getpgrp()) {
        let _ = tcflush(&tty, QueueSelector::IFlush);
    }
}

/// Help and version print as usual; any other parse error prints fixed text that repeats no
/// argument.
fn parse_failed(e: &clap::Error, args: &[OsString]) -> u8 {
    use clap::error::ErrorKind::{DisplayHelp, DisplayVersion};
    if matches!(e.kind(), DisplayHelp | DisplayVersion) {
        let text = clean::text(&e.render().to_string()).text;
        let _ = write!(std::io::stdout(), "{text}");
        return EXIT_OK;
    }
    let names_secrets = secrets::names_secrets(args.get(1..).unwrap_or_default());
    let text = usage::parse_error(e.kind(), names_secrets);
    let _ = writeln!(std::io::stderr(), "{text}");
    EXIT_FAILED
}

fn run(cmd: Cmd) -> u8 {
    let paths = match Paths::from_env() {
        Ok(p) => p,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "sally: {e}");
            return EXIT_FAILED;
        }
    };
    match local(cmd, &paths) {
        Ok(code) => code,
        Err(remote) => run_remote(remote, &paths),
    }
}

/// The commands that need no daemon, or first check what they were given and then connect
/// themselves (`sally run`, `sally drill`, `sally manifest summary --model`); the others come back
/// as `Err`, a chat with its prompt read and checked.
fn local(cmd: Cmd, paths: &Paths) -> Result<u8, Remote> {
    let mut own = stdio::both();
    let mut o = Out {
        out: &mut own.out,
        err: &mut own.err,
    };
    Ok(match cmd {
        Cmd::Doctor => doctor::doctor(&doctor::facts(paths), &mut o),
        Cmd::Manifest { cmd } => {
            let (store, config) = (paths.secrets_file(), paths.config_file());
            let files = local::Files {
                store: &store,
                config: &config,
            };
            match cmd {
                ManifestCmd::Validate { file } => local::manifest_validate(&file, files, &mut o),
                ManifestCmd::Summary { file, model: None } => {
                    local::manifest_summary(&file, files, &mut o)
                }
                ManifestCmd::Summary {
                    file,
                    model: Some(model),
                } => agent::summary(|| connect(paths), &file, &model, files, &mut o),
            }
        }
        Cmd::Run {
            manifest,
            model,
            accept_manifest,
            task_file,
            task,
        } => {
            let (model, accept) = (model.as_deref(), accept_manifest.as_deref());
            let task = Given::one_of(task.as_deref(), task_file.as_deref());
            run_agent(&manifest, model, accept, task, paths, &mut o)
        }
        Cmd::Drill { show: true } => drill::show(&mut o),
        Cmd::Drill { show: false } => run_drill(paths, &mut o),
        Cmd::Audit { cmd } => match cmd {
            AuditCmd::Verify { allow_empty } => {
                local::audit_verify(&paths.audit(), allow_empty, &mut o)
            }
            AuditCmd::Tail { n } => local::audit_tail(&paths.audit(), n, &mut o),
        },
        Cmd::Secrets { cmd } => run_secrets(cmd, paths, &mut o),
        Cmd::Recording { cmd } => recorded::run(cmd, paths, &mut o),
        Cmd::Session { cmd } => return Err(Remote::Session(cmd)),
        Cmd::Sandbox { cmd } => return Err(Remote::Sandbox(cmd)),
        Cmd::Approvals => return Err(Remote::Approvals),
        Cmd::Approve => return Err(Remote::Approve),
        Cmd::Models { cmd } => return Err(Remote::Models(cmd)),
        Cmd::Chat {
            model,
            prompt_file,
            prompt,
        } => {
            let given = Given::one_of(prompt.as_deref(), prompt_file.as_deref());
            let prompt = match chat::prompt(given, &mut o) {
                Ok(text) => text.into_owned(),
                Err(code) => return Ok(code),
            };
            return Err(Remote::Chat { model, prompt });
        }
    })
}

fn connect(paths: &Paths) -> Result<Client, Error> {
    socket_path(paths).and_then(|p| Client::connect(&p))
}

/// `sally run`, given the terminals this process has: the ones it draws on, and the one it asks on
/// when stdin is one too and no value is given in `accept`.
fn run_agent(
    manifest: &Path,
    model: Option<&str>,
    accept: Option<&str>,
    task: Given<'_>,
    paths: &Paths,
    o: &mut Out<'_>,
) -> u8 {
    let (store, config) = (paths.secrets_file(), paths.config_file());
    let run = |terminal: Option<&mut Tty<'_>>, o: &mut Out<'_>| {
        let ask = agent::Ask {
            manifest,
            model,
            accept,
            task,
            files: local::Files {
                store: &store,
                config: &config,
            },
            keys: &recording::program::Program::beside_sally,
            terminal,
            sizes: sizes(),
        };
        agent::run(|| connect(paths), ask, o)
    };
    let asks = accept.is_none() && rustix::termios::isatty(std::io::stdin());
    match asks.then(open_tty).and_then(Result::ok) {
        None => run(None, o),
        Some(tty) => asking(&tty, |terminal| run(Some(terminal), &mut *o))
            .unwrap_or_else(|| no_question(o.err)),
    }
}

/// `sally drill`, on the terminal that stdin is: it has no other consent, and nobody else to ask.
fn run_drill(paths: &Paths, o: &mut Out<'_>) -> u8 {
    let asks = rustix::termios::isatty(std::io::stdin());
    let Some(tty) = asks.then(open_tty).and_then(Result::ok) else {
        let _ = writeln!(
            o.err,
            "sally: a drill asks for consent on a terminal, and there is none; not started"
        );
        return EXIT_REFUSED;
    };
    let (store, config, audit) = (paths.secrets_file(), paths.config_file(), paths.audit());
    let asked = asking(&tty, |terminal| {
        let ask = drill::Ask {
            home: paths.home(),
            audit: &audit,
            files: local::Files {
                store: &store,
                config: &config,
            },
            terminal,
        };
        drill::drill(|| connect(paths), ask, &mut *o)
    });
    asked.unwrap_or_else(|| no_question(o.err))
}

fn stdout_size() -> Size {
    terminal_size(std::io::stdout())
}

fn stderr_size() -> Size {
    terminal_size(std::io::stderr())
}

/// The sizes of stdout and stderr, each when it is a terminal.
fn sizes() -> Sizes<'static> {
    let (out, err): (SizeOf<'static>, SizeOf<'static>) = (&stdout_size, &stderr_size);
    Sizes {
        out: rustix::termios::isatty(std::io::stdout()).then_some(out),
        err: rustix::termios::isatty(std::io::stderr()).then_some(err),
    }
}

fn run_secrets(cmd: SecretsCmd, paths: &Paths, o: &mut Out<'_>) -> u8 {
    let store = paths.secrets_file();
    match cmd {
        SecretsCmd::Set { name } => {
            let mut read = read_value;
            secrets::set(&store, &name, &mut read, o)
        }
        SecretsCmd::List => secrets::list(&store, o),
        SecretsCmd::Rm { name } => secrets::rm(&store, &name, o),
    }
}

fn run_remote(cmd: Remote, paths: &Paths) -> u8 {
    let stdio::Both {
        out: mut stdout,
        err: mut stderr,
    } = stdio::both();
    // The terminal first: without one, `approve` exits before it watches.
    let tty = match cmd {
        Remote::Approve => match open_tty() {
            Ok(t) => Some(t),
            Err(e) => {
                let _ = writeln!(stderr, "sally: approve needs a terminal (/dev/tty): {e}");
                return EXIT_FAILED;
            }
        },
        // As for a launch, stdin must be a terminal too; and a chat has no other consent.
        Remote::Chat { .. } => {
            let asks = rustix::termios::isatty(std::io::stdin());
            match asks.then(open_tty).and_then(Result::ok) {
                Some(t) => Some(t),
                None => {
                    let _ = writeln!(
                        stderr,
                        "sally: a chat asks for consent on a terminal, and there is none; not started"
                    );
                    return EXIT_REFUSED;
                }
            }
        }
        Remote::Session(_) | Remote::Sandbox(_) | Remote::Approvals | Remote::Models(_) => None,
    };
    // The command's output is drawn on marked rows. `sally session start` draws none.
    if let Remote::Sandbox(SandboxCmd::Run { .. }) = &cmd
        && let Err(code) = sizes().check(&mut stderr)
    {
        return code;
    }
    // A launch's gate runs before the daemon is contacted: what it sends is the text it checked.
    let launch = match &cmd {
        Remote::Session(SessionCmd::Start {
            manifest,
            accept_manifest,
            ..
        })
        | Remote::Sandbox(SandboxCmd::Run {
            manifest,
            accept_manifest,
            ..
        }) => match gated(manifest, accept_manifest.as_deref(), paths, &mut stderr) {
            Ok(text) => Some(text),
            Err(code) => return code,
        },
        _ => None,
    };
    let mut client = match connect(paths) {
        Ok(c) => c,
        Err(e) => return failed(&e, &mut stderr),
    };
    let mut o = Out {
        out: &mut stdout,
        err: &mut stderr,
    };
    match (cmd, tty) {
        (Remote::Session(cmd), _) => match (cmd, launch) {
            (SessionCmd::Start { script, .. }, Some(text)) => {
                commands::session_start(&mut client, &text, script.as_deref(), &mut o)
            }
            // The gate gave every launch its text above.
            (SessionCmd::Start { .. }, None) => {
                let _ = writeln!(o.err, "sally: internal: the launch has no checked text");
                EXIT_FAILED
            }
            (SessionCmd::Drive { id }, _) => drive::session_drive(&mut client, &id, &mut o),
            (SessionCmd::List, _) => commands::session_list(&mut client, &mut o),
            (SessionCmd::Stop { id }, _) => commands::session_stop(&mut client, &id, &mut o),
            (SessionCmd::Changes { id }, _) => commands::session_changes(&mut client, &id, &mut o),
        },
        (Remote::Sandbox(SandboxCmd::Run { argv, stdin, .. }), _) => match launch {
            Some(text) => {
                // The caller's input goes into the sandbox only when asked for.
                let input: Box<dyn std::io::Read + Send> = if stdin {
                    Box::new(std::io::stdin())
                } else {
                    Box::new(std::io::empty())
                };
                run::sandbox_run(&mut client, &text, &argv, input, sizes(), &mut o)
            }
            None => {
                let _ = writeln!(o.err, "sally: internal: the launch has no checked text");
                EXIT_FAILED
            }
        },
        (Remote::Approvals, _) => {
            let size = rustix::termios::isatty(std::io::stdout())
                .then(|| terminal_size(std::io::stdout()));
            commands::approvals(&mut client, size, &mut o)
        }
        (Remote::Models(cmd), _) => match cmd {
            ModelsCmd::Pull {
                repo,
                file,
                use_hub_token,
            } => models::pull(&mut client, &repo, &file, use_hub_token, &mut o),
            ModelsCmd::Import { file, sha256 } => {
                models::import(&mut client, &file, sha256.as_deref(), &mut o)
            }
            ModelsCmd::List => models::list(&mut client, &mut o),
            ModelsCmd::Inspect { digest } => models::inspect(&mut client, &digest, &mut o),
            ModelsCmd::Rm { digest } => models::rm(&mut client, &digest, &mut o),
        },
        (Remote::Approve, Some(tty)) => on_terminal(&tty, &mut client, o.err),
        (Remote::Chat { model, prompt }, Some(tty)) => {
            let (store, config) = (paths.secrets_file(), paths.config_file());
            let asked = asking(&tty, |terminal| {
                let ask = chat::Ask {
                    model: &model,
                    prompt: &prompt,
                    files: local::Files {
                        store: &store,
                        config: &config,
                    },
                    terminal,
                    size: sizes().out,
                };
                chat::chat(&mut client, ask, &mut o)
            });
            asked.unwrap_or_else(|| no_question(&mut stderr))
        }
        (Remote::Approve | Remote::Chat { .. }, None) => EXIT_FAILED,
    }
}

/// Says that the terminal cannot be used for the question a launch asks.
fn no_question(err: &mut dyn std::io::Write) -> u8 {
    let _ = writeln!(
        err,
        "sally: the terminal (/dev/tty) could not be opened for the question"
    );
    EXIT_FAILED
}

/// `with` given `tty` to ask on; `None` when it cannot be opened for both ways.
fn asking<T>(tty: &std::fs::File, with: impl FnOnce(&mut Tty<'_>) -> T) -> Option<T> {
    let (Ok(r), Ok(mut w)) = (tty.try_clone(), tty.try_clone()) else {
        return None;
    };
    // One byte at a time, as `approve` reads: nothing typed ahead waits where tcflush cannot
    // reach it.
    let mut input = BufReader::with_capacity(1, r);
    let mut flush = || {
        rustix::termios::tcflush(tty, rustix::termios::QueueSelector::IFlush).map_err(Into::into)
    };
    let mut size = || terminal_size(tty);
    Some(with(&mut Tty {
        input: &mut input,
        output: &mut w,
        flush: &mut flush,
        size: &mut size,
    }))
}

/// The launch gate for the manifest named `manifest` ([`consent::launch_text`]): the text to send,
/// or the exit code. The terminal is `/dev/tty`, opened only when stdin is a terminal too and no
/// hash is given (the hash is the consent then); nothing from stdin is ever an answer.
fn gated(
    manifest: &std::path::Path,
    accept: Option<&str>,
    paths: &Paths,
    err: &mut dyn Sink,
) -> Result<String, u8> {
    let (store, config) = (paths.secrets_file(), paths.config_file());
    let files = local::Files {
        store: &store,
        config: &config,
    };
    let ask = accept.is_none() && rustix::termios::isatty(std::io::stdin());
    let Some(tty) = ask.then(open_tty).and_then(Result::ok) else {
        let g = consent::Gate {
            files,
            accept,
            terminal: None,
        };
        return consent::launch_text(manifest, g, err);
    };
    let asked = asking(&tty, |t| {
        let g = consent::Gate {
            files,
            accept,
            terminal: Some(t),
        };
        consent::launch_text(manifest, g, err)
    });
    asked.unwrap_or_else(|| Err(no_question(err)))
}

/// The secret's value: a prompt with echo off when stdin is a terminal, else piped stdin.
fn read_value() -> Result<zeroize::Zeroizing<String>, secrets::ValueError> {
    let stdin = std::io::stdin();
    if rustix::termios::isatty(&stdin) {
        let tty = open_tty().map_err(|e| secrets::ValueError::Terminal(e.to_string()))?;
        secrets::read_terminal(&tty, "value (not shown): ", &mut std::io::stderr())
    } else {
        // A duplicate of fd 0, read directly: std's own stdin buffer is never wiped.
        let fd = rustix::io::fcntl_dupfd_cloexec(&stdin, 0)
            .map_err(|e| secrets::ValueError::Read(e.to_string()))?;
        secrets::read_piped(&mut std::fs::File::from(fd))
    }
}

fn open_tty() -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
}
