//! OSS Phase 2 (Step 4 P1-2): the API server and its bounded shutdown.
//!
//! `KillMode=mixed` sends `SIGTERM` to the daemon alone, so its running persistent guests can still be asked to sync
//! and power off ([`Manager::graceful_shutdown_persistent`]). Nothing else may then hold the daemon up until systemd's
//! `TimeoutStopSec` SIGKILL (an API outage on every deploy, and an unclean kill):
//!
//! - every ephemeral VMM is SIGKILLed the moment the signal arrives ([`Manager::kill_ephemeral_for_shutdown`]), so
//!   the `/exec`, `/sync` and `/export` streams on them end and their connections close, as they did when systemd
//!   signalled the whole cgroup;
//! - axum's graceful drain waits on every open connection with no deadline of its own (a client that stops reading a
//!   stream, or a stream on a persistent guest that is still running, would hold it forever), so it is cut off
//!   [`DRAIN_MARGIN`] after `SBX_SHUTDOWN_GRACE_S`, counted from the signal; the persistent shutdown runs meanwhile
//!   and is bounded by the same deadline;
//! - a WebSocket exec is not part of that drain: axum lets go of a connection once it is upgraded, and the session runs
//!   in a task of its own. So neither a session nor its drain after the guest's exit (`WS_DRAIN`, 2 s) ever delays the
//!   exit; `main.rs`'s `shutdown_timeout` (1 s) drops those still there. All bounds together, `SBX_SHUTDOWN_GRACE_S`
//!   (35 s) + [`DRAIN_MARGIN`] (2 s) + 1 s, stay under the unit's `TimeoutStopSec` (45 s).
//!
//! Connections still open at the deadline are dropped with the runtime when the daemon exits.

use crate::manager::{Manager, ShutdownReport};
use std::future::{Future, IntoFuture};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;
use tokio::time::Instant;

/// How long past `SBX_SHUTDOWN_GRACE_S` (counted from the signal) the API drain and the persistent shutdown may run
/// before the daemon exits regardless: the persistent shutdown's own deadline plus room for its last teardown. The
/// shipped unit's `TimeoutStopSec=45` stays above the default 35 s grace plus this.
pub const DRAIN_MARGIN: Duration = Duration::from_secs(2);

/// What a shutdown signal starts, in this order: no VMM that exits from now on changes its row
/// ([`Manager::begin_shutdown`]), no balloon pulse runs, every ephemeral VMM is killed, and the clean shutdown of the
/// running persistent sandboxes starts in the background.
fn begin(mgr: &Arc<Manager>) -> JoinHandle<ShutdownReport> {
    // #255 P2-A: before anything is killed, so no VMM that dies now is turned `stopped`.
    mgr.begin_shutdown();
    // Phase 5f: every balloon pulse stops and deflates; none starts any more.
    mgr.balloon.cancel_all();
    mgr.kill_ephemeral_for_shutdown();
    let m = mgr.clone();
    tokio::spawn(async move { m.graceful_shutdown_persistent().await })
}

/// Serve `app` on `listener` until `signal` resolves, then shut down within `SBX_SHUTDOWN_GRACE_S` +
/// [`DRAIN_MARGIN`] (see the module docs): the listener closes at once, in-flight requests drain until that
/// deadline, and the persistent shutdown is awaited until the same deadline. An error of the server itself (before
/// any signal) is returned as it is, with nothing shut down (as before: systemd restarts the unit).
pub async fn serve<S>(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    mgr: Arc<Manager>,
    signal: S,
) -> Result<(), String>
where
    S: Future<Output = ()> + Send + 'static,
{
    let (fired_tx, mut fired_rx) = tokio::sync::oneshot::channel::<(Instant, JoinHandle<ShutdownReport>)>();
    let m = mgr.clone();
    let graceful = async move {
        signal.await;
        let at = Instant::now();
        let _ = fired_tx.send((at, begin(&m)));
    };
    let served = axum::serve(listener, app)
        .with_graceful_shutdown(graceful)
        .into_future();
    let mut served = std::pin::pin!(served);
    // Until the signal: the server only ends on its own on an error (or when it drained at once after the signal).
    let mut done = None;
    let fired = tokio::select! {
        r = &mut served => {
            done = Some(r);
            fired_rx.try_recv().ok()
        }
        f = &mut fired_rx => f.ok(),
    };
    let Some((at, mut persistent)) = fired else {
        return done.unwrap_or(Ok(())).map_err(|e| e.to_string());
    };
    let grace = Duration::from_secs(mgr.cfg.shutdown_grace_s) + DRAIN_MARGIN;
    let deadline = at + grace;
    let served = match done {
        Some(r) => r,
        None => match tokio::time::timeout_at(deadline, &mut served).await {
            Ok(r) => r,
            Err(_) => {
                eprintln!(
                    "home-sandboxd: shutdown: connections still open {} s after the signal: closing them",
                    grace.as_secs()
                );
                Ok(())
            }
        },
    };
    // Bounded by SBX_SHUTDOWN_GRACE_S itself; the deadline only guards against a teardown that never returns.
    if tokio::time::timeout_at(deadline, &mut persistent).await.is_err() {
        persistent.abort();
        eprintln!(
            "home-sandboxd: shutdown: the persistent shutdown did not finish {} s after the signal: left for the \
             startup reconcile",
            grace.as_secs()
        );
    }
    served.map_err(|e| e.to_string())
}
