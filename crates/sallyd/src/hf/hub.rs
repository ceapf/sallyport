//! One whole pull, as `models.pull` asks for it: a client made for this pull alone (its trust
//! roots read afresh), the repository's file list at its default branch, then the one file at
//! the commit that list names.
//!
//! [`Puller`] is the seam the control method holds: dropping the future it answers ends the pull,
//! and every connection closes with it. A step already on a blocking thread runs to its own end:
//! one write (it holds the partial's lock until then), one lookup of the system resolver. The
//! check of the whole file is such a step too, and a long one, so the pull says when it has the
//! whole file, and its holder then waits for the verdict in place of dropping it. So is the wait
//! for the library, as long as whatever holds it: it is not waited for, and keeps the pull's
//! place ([`Underway`]).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use sally_core::hf::names::{RepoId, RepoPath, Revision};
use sally_core::library::Entry;
use sally_core::secrets::Secret;

use super::{HfClient, PullError, SharedLibrary, Underway};
use crate::egress::net::{ProcHostAddrs, SystemResolver, TcpDialer};
use crate::egress::roots::BundleFiles;
use crate::egress::server::{Dialer, HostAddrs, Resolver};

/// The library's [`Gate`](sally_core::library::Gate) of one pull, boxed for the seam.
pub type PullGate = Box<dyn FnOnce(&Entry) -> bool + Send>;

/// A pull under way: dropped, it ends.
pub type Pulling = Pin<Box<dyn Future<Output = Result<Entry, PullError>> + Send>>;

/// What fetches a file of the Hub into the library.
pub trait Puller: Send + Sync + 'static {
    /// Pulls `file` of `repo` into `library`, with `token` on the hops to the Hub itself, if one
    /// is given; it is dropped (wiped) with the pull. `gate` is asked before the blob is linked
    /// and the row inserted; a digest already stored changes nothing and does not ask it.
    /// Nothing is looked up or connected before the first poll.
    ///
    /// `underway` is told, during a poll, that the whole file is in its partial. Dropped from
    /// there on, the check would run on with nobody to tell its verdict to. A wait for the
    /// library that stays behind on a thread when this is dropped keeps a share of it.
    fn pull(
        &self,
        library: SharedLibrary,
        repo: RepoId,
        file: RepoPath,
        token: Option<Secret<String>>,
        underway: Arc<Underway>,
        gate: PullGate,
    ) -> Pulling;
}

/// The Hub over a resolver, a dialer and this host's own addresses.
#[derive(Debug, Clone)]
pub struct Hub<R, D, H> {
    resolver: R,
    dialer: D,
    own: H,
    roots: BundleFiles,
}

/// The Hub as `sallyd` reaches it: the system resolver, plain TCP to a pinned address, this
/// host's own tables, and the system trust bundle owned by root.
pub type SystemHub = Hub<SystemResolver, TcpDialer, ProcHostAddrs>;

impl<R, D, H> Hub<R, D, H> {
    /// The Hub over these seams, its trust anchors read from `roots` at each pull.
    pub const fn new(resolver: R, dialer: D, own: H, roots: BundleFiles) -> Self {
        Self {
            resolver,
            dialer,
            own,
            roots,
        }
    }
}

impl SystemHub {
    /// The production Hub.
    #[must_use]
    pub fn system() -> Self {
        Self::new(
            SystemResolver::default(),
            TcpDialer,
            ProcHostAddrs::default(),
            BundleFiles::default(),
        )
    }
}

impl<R, D, H> Puller for Hub<R, D, H>
where
    R: Resolver + Clone,
    D: Dialer + Clone,
    H: HostAddrs + Clone,
{
    fn pull(
        &self,
        library: SharedLibrary,
        repo: RepoId,
        file: RepoPath,
        token: Option<Secret<String>>,
        underway: Arc<Underway>,
        gate: PullGate,
    ) -> Pulling {
        let (resolver, dialer, own) =
            (self.resolver.clone(), self.dialer.clone(), self.own.clone());
        let roots = self.roots.clone();
        Box::pin(async move {
            let client = tokio::task::spawn_blocking(move || {
                HfClient::with_roots(resolver, dialer, own, &roots, token)
            })
            .await
            .map_err(|_| PullError::Task)??;
            let list = client.files(&repo, &Revision::main()).await?;
            client
                .pull(&library, &repo, &list, &file, &underway, gate)
                .await
        })
    }
}
