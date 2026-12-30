//! The output channel of a harness that a session starts, end to end in containers: what its
//! `harness.exit` says of how it ended and of how much it wrote, and what becomes of a start whose
//! entry does not open the channel as it should.
//!
//! The entry is the real relay but where a test says otherwise, and the harness a shell that does
//! what its task says. The engine is the stand-in (`crates/sally-shim/examples`). These tests
//! never skip.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::time::{Duration, Instant};

use sally_core::manifest::Cpus;
use sally_core::model::fit::EngineSize;
use sallyd::llm::engine::Limits;
use sallyd::sandbox::{EngineKind, HARNESS_EXIT_EVENT, ImageRef, Task, UNLOAD_EVENT};
use sallyd::session::taking::{OUT_SOCK, TAKING_TIMEOUT};
use sallyd::session::{AGENT_SOCK, HarnessStart, ModelStart, StartError, StopOutcome, StopReason};
use serde_json::{Value, json};

mod common;
use common::built::client_image;
use common::container::*;
use common::served::*;

/// The port a harness's relay listens on for `llm.sock`.
const LLM_PORT: u16 = 8080;

/// The test image with the shell line `line` as its entry.
fn entered(line: &str) -> ImageRef {
    image_with(&script(ENTRY_PATH, line))
}

/// A model on the stand-in engine, and a harness with the task `task`.
fn asked(x: &Lx, task: &str) -> ModelStart {
    ModelStart {
        model: x.model(),
        image: as_engine(engine_image("valid")),
        kind: EngineKind::Processor,
        size: EngineSize {
            context: CONTEXT,
            memory: 1 << 30,
        },
        cpus: Cpus::from_millis(1000),
        limits: Limits::default(),
        harness: Some(HarnessStart::of(Task::parse(task).unwrap()).0),
        recording: None,
    }
}

/// The one entry `event`, its arguments.
fn only(x: &Lx, event: &str) -> Value {
    let all = x.events.all();
    let mut found = all.iter().filter(|(e, _)| e == event);
    let (Some((_, args)), None) = (found.next(), found.next()) else {
        panic!("not one {event}: {all:#?}");
    };
    args.clone()
}

/// The `harness.exit` of a session whose harness does `task` and ends by itself, which ends the
/// session, its entries in one order.
async fn exit_of(task: &str) -> Value {
    let x = Lx::new();
    let reg = registry_with(&x, obeying());
    // A launch is refused whose harness is gone at its first look, so this one waits to be told.
    let waiting = format!("until [ -e /tmp/go ]; do sleep 0.1; done; {task}");
    let s = start(&x, &reg, asked(&x, &waiting)).await.unwrap();
    let (code, said) = within(&format!("sp-h-{}", s.id), "touch /tmp/go").await;
    // The harness may take its container away before the command's status is read.
    if code != 0 {
        eprintln!("{task}: {code} {said}");
    }
    until_ended(&x, &reg).await;
    assert_eq!(only(&x, "session.stop")["reason"], "harness-exit", "{task}");
    let all = x.events.all();
    assert_eq!(
        ends(&all),
        [
            HARNESS_EXIT_EVENT,
            UNLOAD_EVENT,
            "session.stop",
            "sandbox.stop harness",
            "sandbox.stop inference",
            "sandbox.stop workspace",
            "session.closed",
        ],
        "{task}: {all:#?}"
    );
    x.assert_no_crash();
    only(&x, HARNESS_EXIT_EVENT)
}

/// RT-AUD-03: the `harness.exit` of a harness that ends by itself has the reason its entry
/// reports, and the bytes read of each stream, whatever they are: control characters, a byte that
/// is not UTF-8, a NUL. A line shaped like one of the entry's own, and bytes shaped like its
/// report, are the harness's output as any other, and change no reason. Control: in-test, the four
/// ends differ in their reason alone from what the task made them.
#[test]
fn rt_aud_03_a_harnesss_exit_has_its_entrys_report_and_the_bytes_it_wrote() {
    rt().block_on(async {
        for (task, reason, out, err) in [
            ("exit 0", "done", "", ""),
            (
                r"printf 'a\033[31m\377\000\n'; printf 'e\003' >&2",
                "done",
                "a\u{1b}[31m?\0\n",
                "e\u{3}",
            ),
            (
                "echo 'sally-shim: the harness ended by signal 9' >&2; exit 3",
                "failed",
                "",
                "sally-shim: the harness ended by signal 9\n",
            ),
            ("printf r; printf l; kill -9 $$", "killed", "rl", ""),
        ] {
            let exit = exit_of(task).await;
            let whole = json!({
                "role": "harness",
                "reason": reason,
                "stdout_bytes": out.len(),
                "stderr_bytes": err.len(),
            });
            assert_eq!(exit, whole, "{task}");
        }
    });
}

/// RT-AUD-03: a harness whose relay loses a listener is ended by its entry, and its `harness.exit`
/// says `relay`. Control: `rt_aud_03_a_harnesss_exit_has_its_entrys_report_and_the_bytes_it_wrote`.
#[test]
fn rt_aud_03_a_harness_that_lost_its_relay_ends_relay() {
    ends_relay(obeying(), 3);
}

/// The image job: the same with the harness on the built image, the clients added and the harness's
/// command replaced by one that idles and writes nothing.
#[test]
#[ignore = "image job only (make images first): runs on target/images/images.lock"]
fn the_built_harness_that_lost_its_relay_ends_relay() {
    ends_relay(client_image("harness"), 0);
}

/// RT-AUD-03's assertions on a harness on `image` whose relay loses a listener, after its command
/// wrote `wrote` bytes.
fn ends_relay(image: ImageRef, wrote: usize) {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry_with(&x, image);
        let s = start(&x, &reg, asked(&x, "echo up; exec sleep 600"))
            .await
            .unwrap();
        let harness = format!("sp-h-{}", s.id);
        until_listening(&x, &harness, LLM_PORT).await;
        let relay = relay_host_pid(&x, &harness).await;
        starve_descriptors(relay);
        // One is enough: the relay cannot accept it, and gives up.
        hold_connections(&x, &harness, LLM_PORT, 1).await;
        until_ended(&x, &reg).await;
        let exit = json!({
            "role": "harness", "reason": "relay", "stdout_bytes": wrote, "stderr_bytes": 0,
        });
        assert_eq!(only(&x, HARNESS_EXIT_EVENT), exit);
        x.assert_no_crash();
    });
}

/// RT-AUD-03: what a harness wrote just before it ended is read and counted whole, although the
/// rate at which it is read while it runs would leave it behind: the last 200 KiB follow a burst
/// that has used up what the rate lets through at once. By hand, with the rest left unread at the
/// harness's end, the count is short.
#[test]
fn rt_aud_03_what_a_harness_wrote_last_is_counted_whole() {
    const FIRST: usize = 300 * 1024;
    const LAST: usize = 200 * 1024;
    rt().block_on(async {
        let print = |n: usize| format!("head -c {n} /dev/zero");
        let exit = exit_of(&format!("{}; {}", print(FIRST), print(LAST))).await;
        let whole = json!({
            "role": "harness",
            "reason": "done",
            "stdout_bytes": FIRST + LAST,
            "stderr_bytes": 0,
        });
        assert_eq!(exit, whole);
    });
}

/// RT-FS-10: a harness cannot open its output channel again. Its three connections are taken, and
/// nobody listens on `out.sock` any more: a fourth is refused, and nothing of it is counted. The
/// entry's own standard error is the container's, which nobody reads. Control: in-test, first, the
/// same command on `agent.sock` connects.
#[test]
fn rt_fs_10_a_harness_cannot_open_its_output_channel_again() {
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry_with(&x, obeying());
        let s = start(&x, &reg, asked(&x, "exec sleep 600")).await.unwrap();
        let harness = format!("sp-h-{}", s.id);
        let connect =
            |sock: &str| format!("printf 1 | timeout 10 {SHIM} --stdio /run/sallyport/{sock} 2>&1");
        let (code, said) = within(&harness, &connect(AGENT_SOCK)).await;
        assert_eq!(code, 0, "control: {said}");
        let (code, said) = within(&harness, &connect(OUT_SOCK)).await;
        assert_eq!(code, 1, "{said}");
        assert!(said.contains("Connection refused"), "{said}");
        let stopped = reg.stop(&s.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
        let exit = json!({
            "role": "harness", "reason": "stopped", "stdout_bytes": 0, "stderr_bytes": 0,
        });
        assert_eq!(only(&x, HARNESS_EXIT_EVENT), exit);
        x.assert_no_crash();
    });
}

/// A harness's task, and an entry, that does nothing.
const IDLE: &str = "exec sleep 600";

/// The start of a session whose harness has the shell line `entry` as its entry fails and says
/// `why`; the session ends `start-failed`, its harness's one `harness.exit` says `exit`, and
/// nothing is left. How long the start took.
async fn fails(entry: &str, why: &str, exit: &str) -> Duration {
    let x = Lx::new();
    let reg = registry_with(&x, entered(entry));
    let began = Instant::now();
    let e = start(&x, &reg, asked(&x, IDLE)).await.unwrap_err();
    let took = began.elapsed();
    assert!(matches!(e, StartError::Output { .. }), "{entry}: {e:?}");
    assert!(e.to_string().contains(why), "{entry}: {e}");
    assert!(reg.list().is_empty() && !x.listed(), "{entry}");
    for event in ["session.stop", "session.closed"] {
        assert_eq!(only(&x, event)["reason"], "start-failed", "{entry}");
    }
    assert_eq!(only(&x, HARNESS_EXIT_EVENT)["reason"], exit, "{entry}");
    assert_eq!(x.events.all().last().unwrap().0, "session.closed");
    x.assert_no_crash();
    took
}

/// The start of a session whose harness has the real entry is answered.
async fn assert_the_real_entry_starts() {
    let x = Lx::new();
    let reg = registry_with(&x, obeying());
    let s = start(&x, &reg, asked(&x, IDLE)).await.expect("control");
    let stopped = reg.stop(&s.id, StopReason::Request).await;
    assert_eq!(stopped, Some(StopOutcome::Stopped));
}

/// RT-AUD-03: a start whose harness never opens its output connections fails once their time is
/// over ([`TAKING_TIMEOUT`]), and leaves nothing: with an entry that idles, and with one that ends
/// before that time is over, whose end is the start's to tell and not the session's. Control:
/// in-test, first, the same start with the real entry is answered.
#[test]
fn rt_aud_03_a_start_whose_harness_opens_no_output_channel_fails() {
    rt().block_on(async {
        assert_the_real_entry_starts().await;
        for (entry, exit) in [(IDLE, "stopped"), ("exec sleep 5", "unknown")] {
            let took = fails(entry, "in time", exit).await;
            assert!(took >= TAKING_TIMEOUT, "{entry}: {took:?}");
        }
    });
}

/// RT-AUD-03: a start whose harness's entry names an output connection twice, or gives a name
/// that there is none of, fails and says so, and leaves nothing. Control: in-test, first, the same
/// start with the real entry is answered.
#[test]
fn rt_aud_03_a_start_whose_output_connections_are_misnamed_fails() {
    let open = |name: &str| {
        format!("(printf {name}; sleep 600) | {SHIM} --stdio /run/sallyport/{OUT_SOCK} & ")
    };
    rt().block_on(async {
        assert_the_real_entry_starts().await;
        let twice = format!("{}{}{IDLE}", open("1"), open("1"));
        fails(&twice, "the same name", "stopped").await;
        let unknown = format!("{}{IDLE}", open("x"));
        fails(&unknown, "has no name", "stopped").await;
    });
}

/// RT-AG-09: a harness that prints without end is read at the channel's rate, on both streams, and
/// its session goes on. Control: in-test, the same printing into a file goes much further in the
/// same time.
#[test]
fn rt_ag_09_a_harness_that_prints_without_end_is_read_at_a_rate() {
    /// How long it prints.
    const SPAN: Duration = Duration::from_secs(10);
    /// What it prints into a file at least meanwhile.
    const FREE: u64 = 64 * 1024 * 1024;
    rt().block_on(async {
        let x = Lx::new();
        let reg = registry_with(&x, obeying());
        let task = "head -c 67108864 /dev/zero > /tmp/free && echo \"$(stat -c %s /tmp/free)\" \
                    > /tmp/size; rm /tmp/free; yes & exec yes >&2";
        let s = start(&x, &reg, asked(&x, task)).await.unwrap();
        let began = Instant::now();
        let harness = format!("sp-h-{}", s.id);
        tokio::time::sleep(SPAN).await;
        let (_, size) = within(&harness, "cat /tmp/size").await;
        assert_eq!(size.trim().parse(), Ok(FREE), "control");
        assert_eq!(reg.list().len(), 1, "it goes on");
        let stopped = reg.stop(&s.id, StopReason::Request).await;
        assert_eq!(stopped, Some(StopOutcome::Stopped));
        let exit = only(&x, HARNESS_EXIT_EVENT);
        let bytes = |k: &str| exit[k].as_u64().unwrap();
        let (out, err) = (bytes("stdout_bytes"), bytes("stderr_bytes"));
        // Printing may have begun before the start was answered.
        let most = 256 * 1024 * (began.elapsed().as_secs() + 6);
        assert!(out + err <= most, "{exit}");
        let least = 256 * 1024 * SPAN.as_secs() / 2;
        assert!(out + err >= least, "{exit}");
        // They take turns.
        assert!(out.abs_diff(err) <= (out + err) / 4, "{exit}");
        x.assert_no_crash();
    });
}
