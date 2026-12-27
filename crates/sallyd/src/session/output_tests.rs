use tokio::io::{AsyncWriteExt as _, DuplexStream, duplex};

use super::super::byte_rate::{OUTPUT_BURST_BYTES, OUTPUT_BYTES_PER_SECOND};
use super::*;

/// What a connection of these tests holds at once, about what the kernel's does.
const PIPE: usize = 208 * 1024;
/// The queue before the text's reader.
const QUEUE: usize = 8;

/// The harness's side of the three.
struct Harness {
    stdout: DuplexStream,
    stderr: DuplexStream,
    report: DuplexStream,
}

fn three() -> (Harness, Taken<DuplexStream>) {
    let [(a, stdout), (b, stderr), (c, report)] = [(); 3].map(|()| duplex(PIPE));
    (
        Harness {
            stdout: a,
            stderr: b,
            report: c,
        },
        Taken {
            stdout,
            stderr,
            report,
        },
    )
}

/// A rate that never waits.
fn free() -> ByteRate {
    ByteRate::starting(u32::MAX, u32::MAX, Instant::now())
}

fn documented() -> ByteRate {
    ByteRate::starting(OUTPUT_BYTES_PER_SECOND, OUTPUT_BURST_BYTES, Instant::now())
}

/// A reading under way.
struct Reading {
    end: watch::Sender<Option<End>>,
    rx: mpsc::Receiver<Chunk>,
    tx: mpsc::Sender<Chunk>,
    task: tokio::task::JoinHandle<Rest>,
}

fn reading(taken: Taken<DuplexStream>, rate: ByteRate) -> Reading {
    let (tx, rx) = mpsc::channel(QUEUE);
    let (end, ends) = watch::channel(None);
    let to = tx.clone();
    let task = tokio::spawn(async move { read(taken, rate, &to, ends).await });
    Reading { end, rx, tx, task }
}

impl Reading {
    /// The end `how`: what was read, and all the text that was not taken yet, of each stream.
    async fn ends(self, how: End) -> (OutputRead, String, String) {
        self.end.send_replace(Some(how));
        let Self {
            mut rx, tx, task, ..
        } = self;
        let rest = task.await.unwrap();
        let read = rest.read();
        let sending = tokio::spawn(async move { rest.send(&tx).await });
        let (mut out, mut err) = (String::new(), String::new());
        while let Some(c) = rx.recv().await {
            match c.stream {
                Stream::Stdout => out.push_str(&c.text),
                Stream::Stderr => err.push_str(&c.text),
            }
        }
        sending.await.unwrap();
        (read, out, err)
    }
}

/// `n` bytes that name their place, without a newline.
fn line(n: usize) -> String {
    let mut s: String = (0..=n / 8).map(|i| format!("{i:07}.")).collect();
    s.truncate(n);
    s
}

/// A line longer than anything that is held arrives in parts, whole and in order (RT-CLI-01).
#[tokio::test(start_paused = true)]
async fn a_line_of_a_mebibyte_arrives_whole_and_in_order() {
    let (mut h, taken) = three();
    let mut r = reading(taken, documented());
    let want = line(1024 * 1024);
    let sent = want.clone();
    let writer = tokio::spawn(async move {
        h.stdout.write_all(sent.as_bytes()).await.unwrap();
        h
    });
    let mut got = String::new();
    while got.len() < want.len() {
        let c = r.rx.recv().await.unwrap();
        assert_eq!(c.stream, Stream::Stdout);
        assert!(c.text.len() <= MAX_OUTPUT_CHUNK);
        got.push_str(&c.text);
    }
    assert!(got == want);
    drop(writer.await.unwrap());
    let (read, out, err) = r.ends(End::Itself).await;
    assert_eq!((out.as_str(), err.as_str()), ("", ""));
    assert_eq!(read.stdout, 1024 * 1024);
    assert_eq!((read.stderr, read.cut), (0, false));
}

/// What the harness writes past the rate waits in its own connection: over ten seconds it gets the
/// rate, the burst and a chunk, and no more is read.
#[tokio::test(start_paused = true)]
async fn an_endless_writer_waits_on_its_own_connection() {
    let (mut h, taken) = three();
    let mut r = reading(taken, documented());
    let writer =
        tokio::spawn(async move { while h.stdout.write_all(&[b'y'; 4096]).await.is_ok() {} });
    let taker = tokio::spawn(async move { while r.rx.recv().await.is_some() {} });
    tokio::time::sleep(Duration::from_secs(10)).await;
    r.end.send_replace(Some(End::Stopped));
    let rest = r.task.await.unwrap();
    let most = 11 * u64::from(OUTPUT_BYTES_PER_SECOND);
    let chunk = u64::try_from(MAX_OUTPUT_CHUNK).unwrap();
    let read = rest.read().stdout;
    assert!((most - chunk..=most + chunk).contains(&read), "{read}");
    drop((rest, r.tx));
    taker.await.unwrap();
    writer.abort();
}

/// A harness that writes a byte at a time gets no turn for each: what it wrote in a gap comes in
/// one read, and nothing of it is lost.
#[tokio::test(start_paused = true)]
async fn a_writer_of_single_bytes_is_read_once_a_gap() {
    const WRITTEN: usize = 5_000;
    let (mut h, taken) = three();
    let mut r = reading(taken, documented());
    let started = Instant::now();
    let writer = tokio::spawn(async move {
        for _ in 0..WRITTEN {
            h.stdout.write_all(b"y").await.unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        h
    });
    let (mut turns, mut got) = (0, 0);
    while got < WRITTEN {
        got += r.rx.recv().await.unwrap().text.len();
        turns += 1;
    }
    assert_eq!(got, WRITTEN);
    let most = started.elapsed().as_millis() / READ_GAP.as_millis() + 1;
    assert!(turns <= most, "{turns} reads, at most {most}");
    assert!(turns >= most / 2, "control: {turns} reads of {most}");
    assert_eq!(READ_GAP, Duration::from_millis(5));
    drop(writer.await.unwrap());
}

/// A text nobody takes stops the reading: the queue, and a chunk that waits.
#[tokio::test(start_paused = true)]
async fn a_reader_that_takes_nothing_holds_the_harness_back() {
    let (mut h, taken) = three();
    let r = reading(taken, free());
    let writer =
        tokio::spawn(async move { while h.stdout.write_all(&[b'y'; 4096]).await.is_ok() {} });
    tokio::time::sleep(Duration::from_secs(60)).await;
    r.end.send_replace(Some(End::Stopped));
    let read = r.task.await.unwrap().read();
    let most = u64::try_from((QUEUE + 1) * MAX_OUTPUT_CHUNK).unwrap();
    assert_eq!(read.stdout, most);
    assert!(!read.cut);
    writer.abort();
}

/// Whichever stream floods, the other's word comes after at most one more chunk of the flood.
#[tokio::test(start_paused = true)]
async fn a_flood_on_one_stream_does_not_starve_the_other() {
    for flooded in [Stream::Stdout, Stream::Stderr] {
        let (h, taken) = three();
        let (mut flood, mut quiet) = match flooded {
            Stream::Stdout => (h.stdout, h.stderr),
            Stream::Stderr => (h.stderr, h.stdout),
        };
        let writer =
            tokio::spawn(async move { while flood.write_all(&[b'y'; 4096]).await.is_ok() {} });
        let mut r = reading(taken, documented());
        for _ in 0..QUEUE * 4 {
            assert_eq!(r.rx.recv().await.unwrap().stream, flooded);
        }
        quiet.write_all(b"here").await.unwrap();
        // What was queued or under way, one turn of the flood, then the word.
        let mut before = 0;
        let c = loop {
            let c = r.rx.recv().await.unwrap();
            if c.stream != flooded {
                break c;
            }
            before += 1;
        };
        assert_eq!(c.text, "here");
        assert!(before <= QUEUE + 2, "{flooded:?}: {before}");
        writer.abort();
    }
}

/// The last words of a harness are read whole and counted, though its text's reader takes nothing
/// meanwhile and its rate is used up; and then arrive, at that reader's pace.
#[tokio::test(start_paused = true)]
async fn what_is_left_at_the_end_is_read_whole_whatever_the_reader_does() {
    let (mut h, taken) = three();
    let slow = ByteRate::starting(1, 1, Instant::now());
    let r = reading(taken, slow);
    let (out, err) = (line(200 * 1024), line(1000));
    h.stdout.write_all(out.as_bytes()).await.unwrap();
    h.stderr.write_all(err.as_bytes()).await.unwrap();
    h.report.write_all(b"e\x07").await.unwrap();
    drop(h);
    // Its first chunk is read by then, and the rate holds the next back for hours.
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert_eq!(r.rx.len(), 1, "control: the reading pauses");
    let started = Instant::now();
    let (read, got_out, got_err) = r.ends(End::Itself).await;
    assert_eq!(started.elapsed(), Duration::ZERO);
    assert!(got_out == out);
    assert_eq!(got_err, err);
    let want = OutputRead {
        stdout: 200 * 1024,
        stderr: 1000,
        cut: false,
        report: Some(Report::Failed),
    };
    assert_eq!(read, want);
}

/// A chunk that was waiting for its reader when the harness ended comes first, and once.
#[tokio::test(start_paused = true)]
async fn the_chunk_that_waited_comes_before_what_was_left() {
    let (mut h, taken) = three();
    let r = reading(taken, free());
    let want = line(12 * MAX_OUTPUT_CHUNK);
    h.stdout.write_all(want.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    drop(h);
    let (read, got, _) = r.ends(End::Itself).await;
    assert!(got == want);
    assert_eq!(read.stdout, u64::try_from(want.len()).unwrap());
}

/// A stream that something still holds open is given up after the bound, and said to be cut;
/// what had come of both is there.
#[tokio::test(start_paused = true)]
async fn a_held_stream_is_cut_after_the_bound() {
    for held in [Stream::Stdout, Stream::Stderr] {
        let (mut h, taken) = three();
        h.stdout.write_all(b"out").await.unwrap();
        h.stderr.write_all(b"err").await.unwrap();
        h.report.write_all(b"l").await.unwrap();
        let r = reading(taken, documented());
        let kept = match held {
            Stream::Stdout => h.stdout,
            Stream::Stderr => h.stderr,
        };
        drop(h.report);
        let started = Instant::now();
        let (read, out, err) = r.ends(End::Itself).await;
        assert_eq!(started.elapsed(), REST_TIMEOUT, "{held:?}");
        assert_eq!((out.as_str(), err.as_str()), ("out", "err"));
        let want = OutputRead {
            stdout: 3,
            stderr: 3,
            cut: true,
            report: Some(Report::Relay),
        };
        assert_eq!(read, want, "{held:?}");
        drop(kept);
    }
    assert_eq!(REST_TIMEOUT, Duration::from_millis(500));
}

/// A stream whose read fails, while its harness runs or once it has ended, was not read to its end.
#[tokio::test(start_paused = true)]
async fn a_stream_that_fails_is_cut() {
    /// Gives three bytes, then fails.
    struct Failing(bool);
    impl AsyncRead for Failing {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            if std::mem::replace(&mut self.0, true) {
                return std::task::Poll::Ready(Err(std::io::ErrorKind::ConnectionReset.into()));
            }
            buf.put_slice(b"abc");
            std::task::Poll::Ready(Ok(()))
        }
    }
    type Either = Box<dyn AsyncRead + Send + Unpin>;
    for before in [Duration::ZERO, Duration::from_secs(1)] {
        let taken = Taken::<Either> {
            stdout: Box::new(Failing(false)),
            stderr: Box::new(tokio::io::empty()),
            report: Box::new(&b"e\0"[..]),
        };
        let (tx, _rx) = mpsc::channel(QUEUE);
        let (end, ends) = watch::channel(None);
        let task = tokio::spawn(async move { read(taken, free(), &tx, ends).await });
        tokio::time::sleep(before).await;
        end.send_replace(Some(End::Itself));
        let want = OutputRead {
            stdout: 3,
            stderr: 0,
            cut: true,
            report: Some(Report::Done),
        };
        assert_eq!(task.await.unwrap().read(), want, "{before:?}");
    }
}

/// At most [`MAX_REST`] of a stream is taken into memory: exactly that much is all of it, and a
/// byte more is cut.
#[tokio::test(start_paused = true)]
async fn the_rest_of_a_stream_has_a_size() {
    assert_eq!(MAX_REST, 262_144);
    for (more, cut) in [(0, false), (1, true)] {
        let (stdout, reader) = duplex(MAX_REST + 1);
        let (h, mut taken) = three();
        taken.stdout = reader;
        let r = reading(taken, free());
        r.end.send_replace(Some(End::Itself));
        let mut stdout = stdout;
        stdout
            .write_all(&vec![b'x'; MAX_REST + more])
            .await
            .unwrap();
        drop((stdout, h));
        let (read, out, _) = r.ends(End::Itself).await;
        assert_eq!(read.cut, cut, "{more}");
        assert_eq!(out.len(), MAX_REST);
        assert_eq!(read.stdout, u64::try_from(MAX_REST).unwrap());
    }
}

/// The bound holds to the byte when the reads do not fill a chunk each: a first read of one byte
/// leaves the last one a chunk less one.
#[tokio::test]
async fn the_rest_of_a_stream_has_its_size_whatever_the_reads_give() {
    for (more, whole) in [(0, true), (1, false)] {
        let first: &[u8] = b"x";
        let then = vec![b'y'; MAX_REST - 1 + more];
        let mut side = Side::of(first.chain(then.as_slice()), Stream::Stdout);
        let mut rest = Vec::new();
        side.read_rest(&mut rest).await;
        assert_eq!(rest.len(), MAX_REST, "{more}");
        assert_eq!(side.bytes, u64::try_from(MAX_REST).unwrap(), "{more}");
        assert_eq!(side.whole, whole, "{more}");
    }
}

/// `sallyd`'s own end, or nobody left to tell of one: reading ends at once, also in the middle of
/// a pause, nothing is cut, and the report is not asked for.
#[tokio::test(start_paused = true)]
async fn a_stop_ends_the_reading_at_once() {
    let slow = || ByteRate::starting(1, 1, Instant::now());
    for (told, rate) in [
        (true, documented()),
        (false, documented()),
        (true, slow()),
        (false, slow()),
    ] {
        let (mut h, taken) = three();
        let mut r = reading(taken, rate);
        h.stdout.write_all(b"before").await.unwrap();
        h.report.write_all(b"e\0").await.unwrap();
        assert_eq!(r.rx.recv().await.unwrap().text, "before");
        tokio::time::sleep(READ_GAP / 2).await;
        let started = Instant::now();
        if told {
            r.end.send_replace(Some(End::Stopped));
        } else {
            drop(r.end);
        }
        let read = r.task.await.unwrap().read();
        assert_eq!(started.elapsed(), Duration::ZERO);
        let want = OutputRead {
            stdout: 6,
            ..OutputRead::default()
        };
        assert_eq!(read, want, "{told}");
        drop(h);
    }
}

/// Both streams closed by a harness that runs on: nothing more is read, and its end is waited for.
#[tokio::test(start_paused = true)]
async fn a_harness_that_closed_its_streams_runs_on() {
    let (mut h, taken) = three();
    h.stdout.write_all(b"last").await.unwrap();
    drop((h.stdout, h.stderr));
    let mut r = reading(taken, documented());
    assert_eq!(r.rx.recv().await.unwrap().text, "last");
    tokio::time::sleep(Duration::from_secs(3600)).await;
    assert!(!r.task.is_finished());
    h.report.write_all(b"s\x09").await.unwrap();
    drop(h.report);
    let (read, ..) = r.ends(End::Itself).await;
    assert!(!read.cut);
    assert_eq!(read.report, Some(Report::Killed));
}

/// What a sandbox writes is text by the time it is handed on, each stream by an escaper of its own:
/// a character cut between two reads is whole, one cut at the end is its bytes, also when the
/// harness's end came between.
#[tokio::test(start_paused = true)]
async fn text_is_escaped_per_stream_across_reads_and_the_end() {
    let (mut h, taken) = three();
    let mut r = reading(taken, documented());
    h.stdout.write_all(b"\x1b[2J\xc3").await.unwrap();
    assert_eq!(r.rx.recv().await.unwrap().text, "\\x1b[2J");
    h.stderr.write_all(b"\xa9").await.unwrap();
    let c = r.rx.recv().await.unwrap();
    assert_eq!((c.stream, c.text.as_str()), (Stream::Stderr, "\\xa9"));
    let started = Instant::now();
    // Written with the end told first, so that it is what was left.
    r.end.send_replace(Some(End::Itself));
    h.stdout.write_all(b"\xa9 \xe2\x82").await.unwrap();
    drop(h);
    let (read, out, err) = r.ends(End::Itself).await;
    assert_eq!(started.elapsed(), Duration::ZERO);
    assert_eq!(out, "\\u{e9} \\xe2\\x82");
    assert_eq!(err, "");
    assert_eq!((read.stdout, read.stderr, read.cut), (9, 1, false));
}

/// Only a report with its end is one: a longer one, and one whose connection stays open, are none.
#[tokio::test(start_paused = true)]
async fn a_report_is_read_to_its_end() {
    for (bytes, closed, want) in [
        (&b"e\0"[..], true, Some(Report::Done)),
        (b"e\0", false, None),
        (b"e\0\0", true, None),
        (b"e\0\0\0\0", false, None),
        (b"", true, None),
    ] {
        let (mut h, taken) = three();
        h.report.write_all(bytes).await.unwrap();
        drop((h.stdout, h.stderr));
        let held = (!closed).then_some(h.report);
        let r = reading(taken, documented());
        let (read, ..) = r.ends(End::Itself).await;
        assert_eq!(read.report, want, "{bytes:?} {closed}");
        assert!(!read.cut);
        drop(held);
    }
}

/// A reader of the text that went away changes nothing for the harness: it is read on, and counted.
#[tokio::test(start_paused = true)]
async fn a_harness_whose_reader_is_gone_is_read_on() {
    let (mut h, taken) = three();
    let mut r = reading(taken, free());
    r.rx.close();
    let bytes = vec![b'x'; 40 * MAX_OUTPUT_CHUNK];
    h.stdout.write_all(&bytes).await.unwrap();
    drop(h);
    r.end.send_replace(Some(End::Itself));
    let rest = r.task.await.unwrap();
    assert_eq!(rest.read().stdout, u64::try_from(bytes.len()).unwrap());
    let shown = format!("{rest:?}");
    assert!(shown.starts_with("Rest { read: OutputRead"), "{shown}");
    assert!(!shown.contains('x'), "the text is not shown");
    rest.send(&r.tx).await;
}
