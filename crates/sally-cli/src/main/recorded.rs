//! `sally recording` as the binary runs it: its command line, and the terminal that a passphrase is
//! asked on. What the commands do is in [`sally_cli::recording`].

use std::path::{Path, PathBuf};

use clap::Subcommand;
use sally_cli::commands::Out;
use sally_cli::recording::program::Program;
use sally_cli::recording::read::{self, Kept, Show, Source};
use sally_cli::recording::{self, AskHidden, Setup};
use sally_cli::{EXIT_FAILED, EXIT_REFUSED, secrets};
use sally_core::paths::Paths;

use crate::{connect, open_tty, sizes};

#[derive(Subcommand)]
pub enum RecordingCmd {
    /// Make your key pair. What is locked with the public key opens with the private key alone.
    /// The public key goes into config.toml. The private key goes into a new file, locked with a
    /// passphrase that is asked twice on this terminal and is never an argument; use a long one,
    /// since whoever has the file can try as many as they like. Keep the file off this computer:
    /// a lost key, or a lost passphrase, means lost recordings. Write down the public key's
    /// SHA-256 that is printed: a key that somebody else put into config.toml has another one.
    /// A key that is configured already is never replaced; the command then prints its SHA-256.
    /// Only a session whose manifest has `audit.record: conversation` is recorded.
    Setup {
        /// The new file for the private key. A name that exists is refused, and so is the folder of
        /// config.toml. Stopped half way (Ctrl-C), the command can leave the file: it is of no use.
        file: PathBuf,
    },
    /// Check a session's recording against the audit log; no key is needed. Every frame has to be
    /// whole, in its place and the one that the log names. The first that is not is said; the log
    /// names the last frame of each chat, so of a frame that is right in itself and not the log's
    /// the chat is said. It finds what was changed after it was written. It is no proof against
    /// someone with your account, who can write both anew. Exit 1 when the recording or the log is
    /// not right, the recording is gone or the session was not recorded, 2 when one of them cannot
    /// be read. Exit 0 also when the log does not count the frames, when it has no entry for the
    /// last of them, or when the file ends in a part of one: read what the output says of that.
    Verify {
        /// The session's id, as `sally audit tail` shows it.
        id: String,
    },
    /// Show what a recorded session's model was sent and said. Give the session's id, or `--file`
    /// for a recording that was brought to another computer. A session's recording is checked first,
    /// as `verify` does, and one that is not right is not shown; `--file` checks its frames alone
    /// and shows those before the first bad one. The passphrase of your private key is asked on
    /// this terminal. sallyd has to say, before that and after it, that no session is there, none is
    /// starting and nothing of a failed start is left; with `--file` it need not run, and one that
    /// is not found is taken for none. A session that begins later is not noticed: start none
    /// meanwhile. The text is untrusted: each byte that is not plain text is shown as an escape. Off
    /// a terminal it goes to the output unlocked: keep such a file as you keep the key. Exit 1 while
    /// a session is there or sallyd does not say how many it holds, when there is no terminal to ask
    /// on, or when the recording, the key's file or the passphrase is of no use; 2 when one of the
    /// files cannot be read, sallyd cannot be reached or gives an error, sally-keys gives no answer,
    /// or the output takes no more.
    Show {
        /// The session's id.
        #[arg(required_unless_present = "file")]
        id: Option<String>,
        /// A recording's file, compared with no audit log.
        #[arg(long, conflicts_with = "id")]
        file: Option<PathBuf>,
        /// The file of your private key, as `sally recording setup` made it.
        #[arg(long)]
        key: PathBuf,
    },
}

/// Runs `cmd`.
pub fn run(cmd: RecordingCmd, paths: &Paths, o: &mut Out<'_>) -> u8 {
    let (state, audit) = (paths.state(), paths.audit());
    let kept = Kept {
        state: &state,
        audit: &audit,
    };
    match cmd {
        RecordingCmd::Setup { file } => set_up(&file, paths, o),
        RecordingCmd::Verify { id } => read::verify(&id, kept, o),
        RecordingCmd::Show { id, file, key } => {
            let source = match (&id, &file) {
                (_, Some(file)) => Source::File(file),
                (Some(id), None) => Source::Session(id, kept),
                // The command line needs one of them, so this is not reached.
                (None, None) => {
                    let _ = writeln!(o.err, "sally: give a session's id, or --file");
                    return EXIT_FAILED;
                }
            };
            show(source, &key, paths, o)
        }
    }
}

/// `sally recording setup`: it holds the passphrase, and of the private key the locked file only.
fn set_up(file: &Path, paths: &Paths, o: &mut Out<'_>) -> u8 {
    with_passphrase("nothing was made", o, |ask, program, o| {
        let setup = Setup {
            config: &paths.config_file(),
            key_file: file,
            ask,
            program,
        };
        recording::setup(setup, o)
    })
}

/// `sally recording show`: it holds the passphrase, the session's key and the text.
fn show(source: Source<'_>, key_file: &Path, paths: &Paths, o: &mut Out<'_>) -> u8 {
    with_passphrase("nothing was shown", o, |ask, program, o| {
        let show = Show {
            source,
            key_file,
            ask,
            program,
            connect: &mut || connect(paths),
            size: sizes().out,
        };
        read::show(show, o)
    })
}

/// `with` given what asks for a passphrase and the program that uses it: it is asked on the terminal
/// that stdin is, and nowhere else. Otherwise `nothing` is said. Core dumps are off already, as for
/// every command (`main`).
fn with_passphrase(
    nothing: &str,
    o: &mut Out<'_>,
    with: impl FnOnce(AskHidden<'_>, &Program, &mut Out<'_>) -> u8,
) -> u8 {
    let asks = rustix::termios::isatty(std::io::stdin());
    let Some(tty) = asks.then(open_tty).and_then(Result::ok) else {
        let _ = writeln!(
            o.err,
            "sally: the passphrase is asked on a terminal, and there is none; {nothing}"
        );
        return EXIT_REFUSED;
    };
    let program = match Program::beside_sally() {
        Ok(program) => program,
        Err(e) => {
            let _ = writeln!(o.err, "sally: {e}; {nothing}");
            return EXIT_FAILED;
        }
    };
    let mut ask = |prompt: &str| secrets::read_terminal(&tty, prompt, &mut &tty);
    with(&mut ask, &program, o)
}
