use std::time::Duration;

use sally_proto::Stream;

use super::*;

const DONE: HarnessEnd = HarnessEnd {
    reason: HarnessExit::Done,
    cut: true,
};

fn text(text: &str) -> Chunk {
    Chunk {
        stream: Stream::Stdout,
        text: text.to_owned(),
    }
}

fn run() -> (Client, HarnessRun) {
    let (start, run) = HarnessStart::of(Task::parse("t").unwrap());
    (start.client, run)
}

/// Whether `run` has nothing to send now.
async fn waits(run: &mut HarnessRun) -> bool {
    let next = tokio::time::timeout(Duration::from_millis(50), run.next());
    next.await.is_err()
}

/// The end comes last, whatever was told first: after all of the text, also what is still to come,
/// and after the answer of the session's stop.
#[tokio::test(start_paused = true)]
async fn the_end_follows_the_last_text_and_the_stops_answer() {
    let (client, mut run) = run();
    let Client { output, end } = client;
    assert!(waits(&mut run).await);
    output.send(text("a")).await.unwrap();
    let reply = end.ending(StopReason::HarnessExit, DONE).unwrap();
    assert_eq!(run.next().await, RunEvent::Output(text("a")));
    assert!(waits(&mut run).await, "the output is not over");
    output.send(text("b")).await.unwrap();
    drop(output);
    assert_eq!(run.next().await, RunEvent::Output(text("b")));
    assert!(waits(&mut run).await, "the stop is not answered");
    reply.send(StopOutcome::Stopped).unwrap();
    let want = RunEnd {
        reason: StopReason::HarnessExit,
        harness: HarnessExit::Done,
        closed: true,
        output_cut: true,
    };
    assert_eq!(run.next().await, RunEvent::Ended(want));
}

/// A stop that failed, or whose answer never comes, leaves a session that is not closed; the client
/// is told so and does not wait for more.
#[tokio::test]
async fn a_session_that_is_not_confirmed_gone_is_told_as_not_closed() {
    for answer in [Some(StopOutcome::Failed("a container".into())), None] {
        let (client, mut run) = run();
        let Client { output, end } = client;
        drop(output);
        let harness = HarnessEnd {
            reason: HarnessExit::Stopped,
            cut: false,
        };
        let reply = end.ending(StopReason::Timeout, harness).unwrap();
        match answer {
            Some(answer) => reply.send(answer).unwrap(),
            None => drop(reply),
        }
        let want = RunEnd {
            reason: StopReason::Timeout,
            harness: HarnessExit::Stopped,
            closed: false,
            output_cut: false,
        };
        assert_eq!(run.next().await, RunEvent::Ended(want));
    }
}

/// A supervisor that is gone without a word is no end, but the text before it is sent.
#[tokio::test]
async fn a_lost_supervisor_is_no_end() {
    let (client, mut run) = run();
    let Client { output, end } = client;
    output.send(text("a")).await.unwrap();
    drop((output, end));
    assert_eq!(run.next().await, RunEvent::Output(text("a")));
    assert_eq!(run.next().await, RunEvent::Lost);
}

/// A client that has left is told nothing, and no answer is owed to it.
#[test]
fn a_client_that_left_is_owed_no_answer() {
    let (client, run) = run();
    drop(run);
    assert!(client.end.ending(StopReason::Request, DONE).is_none());
}
