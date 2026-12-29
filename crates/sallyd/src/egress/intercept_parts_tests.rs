//! Tests of the hyper builders of an intercepted tunnel.

use std::convert::Infallible;
use std::io;

use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::coop::poll_proceed;

use super::*;

/// A stand-in for a client whose reads keep the proxy's task busy: it gives `head`, if there is any,
/// and no byte after that, and every later read uses up the task's budget and waits.
struct Busy {
    head: &'static [u8],
    reads: usize,
}

impl AsyncRead for Busy {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.reads += 1;
        let head = std::mem::take(&mut self.head);
        if !head.is_empty() {
            buf.put_slice(head);
            return Poll::Ready(Ok(()));
        }
        while let Poll::Ready(step) = poll_proceed(cx) {
            step.made_progress();
        }
        Poll::Pending
    }
}

impl AsyncWrite for Busy {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// The limit for a head ends the wait for one also when the client leaves the task no budget: the
/// timer would otherwise never be looked at. It does not end it sooner.
#[tokio::test]
async fn a_client_that_uses_up_the_budget_does_not_outlast_the_head_limit() {
    outlasts_nothing(b"GET /echo HT").await;
}

/// The same limit covers the wait for a head that is never begun.
#[tokio::test]
async fn nor_does_one_that_never_begins_a_head() {
    outlasts_nothing(b"").await;
}

/// A client that sends `begun` of a head and then keeps the proxy busy ends at the limit.
async fn outlasts_nothing(begun: &'static [u8]) {
    let head = Duration::from_millis(100);
    let mut client = Busy {
        head: begun,
        reads: 0,
    };
    let service = service_fn(|_| async { Ok::<_, Infallible>(reply_response(Reason::Malformed)) });
    let began = std::time::Instant::now();
    let served = client_builder(head).serve_connection(TokioIo::new(&mut client), service);
    let ended = tokio::time::timeout(Duration::from_secs(5), served)
        .await
        .expect("the client outlasted the limit for a head");
    let e = ended.unwrap_err();
    assert!(e.is_timeout(), "{e:?}");
    assert!(began.elapsed() >= head, "{:?}", began.elapsed());
    assert!(client.reads > 2, "control: {} reads", client.reads);
}
