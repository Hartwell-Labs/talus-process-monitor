//! Core → dashboard feed.
//!
//! This module is the **only** bridge between the detection core
//! ([`Monitor`]) and any user interface. It has no UI dependency and is always
//! compiled, even with `--no-default-features` (headless builds):
//!
//! * the poll thread lives here, owns the [`Monitor`], and turns raw eBPF
//!   output into immutable [`DashboardSnapshot`] values;
//! * the TUI (or any other front-end) only receives snapshots over a channel
//!   and never touches monitor internals, so it can be removed, replaced or
//!   built without the core being affected.
//!
//! The split also keeps the heavy aggregates (process tree, top files,
//! extension map) on a 2-second cadence while events flow on every poll.

use std::collections::{HashMap, VecDeque};
use std::sync::mpsc::{self, Receiver};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::memlp::Assessment;
use crate::monitor::{
    format_ktime, FileRank, Monitor, Output, ProcStats, RateSample, TUI_SNAPSHOT_EVENT_CAP,
};

/// Minimum interval between full (heavy) snapshots built by the poll thread.
pub const HEAVY_REFRESH: Duration = Duration::from_millis(2000);
/// Max processes carried per heavy snapshot (busiest by window + heaviest by lifetime).
pub const TUI_PROC_LIMIT: usize = 128;
/// Cap on events carried in one snapshot (most recent are kept).
pub const SNAPSHOT_EVENT_CAP: usize = TUI_SNAPSHOT_EVENT_CAP;
/// Poll cadence of the dashboard feed (10 FPS keeps the rate strip smooth).
pub const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// One row in the event/alert stream rendered by the dashboard.
#[derive(Clone)]
pub struct DashboardEvent {
    pub ts: String,
    pub kind: String,
    pub pid: u32,
    pub comm: String,
    pub file: Option<String>,
    pub is_alert: bool,
    pub opens: u64,
    pub score: u8,
    pub early: bool,
    pub reasons: Vec<&'static str>,
    pub memlp: Option<Assessment>,
}

/// Immutable view of the monitor for one dashboard frame.
pub struct DashboardSnapshot {
    pub events: Vec<DashboardEvent>,
    pub stats: Vec<ProcStats>,
    /// `(depth, pid, comm, opens, alerts)`
    pub tree: Vec<(usize, u32, String, u64, u64)>,
    pub top_files: Vec<FileRank>,
    pub exts: HashMap<String, u64>,
    pub rates: VecDeque<RateSample>,
    /// Instantaneous rates for the current partial second (exec, open, alert).
    pub live_rates: (f64, f64, f64),
    pub total: u64,
    pub lost: u64,
    pub uptime: u64,
    /// `false` for a light snapshot (events + counters only): the process
    /// tree, per-process stats, top files and extension maps are then empty
    /// and the UI leaves the existing panels untouched.
    pub refresh: bool,
}

impl DashboardSnapshot {
    /// A light snapshot: only events and counters are filled in.
    fn light(events: Vec<DashboardEvent>, monitor: &Monitor) -> Self {
        Self {
            events,
            stats: Vec::new(),
            tree: Vec::new(),
            top_files: Vec::new(),
            exts: HashMap::new(),
            rates: monitor.rate_history().clone(),
            live_rates: monitor.live_rates(),
            total: monitor.total_events,
            lost: monitor.total_lost,
            uptime: monitor.uptime().as_secs(),
            refresh: false,
        }
    }

    /// A full snapshot: aggregates are rebuilt from the monitor.
    fn heavy(events: Vec<DashboardEvent>, monitor: &Monitor) -> Self {
        let tree_raw = {
            let tree = monitor.build_process_tree();
            Monitor::flatten_tree(&tree)
                .into_iter()
                .map(|(depth, node)| {
                    (
                        depth,
                        node.pid,
                        node.comm.clone(),
                        node.total_opens,
                        node.alerts,
                    )
                })
                .collect::<Vec<_>>()
        };
        Self {
            events,
            stats: monitor.stats_top(TUI_PROC_LIMIT),
            tree: tree_raw,
            top_files: monitor.top_files(20),
            exts: monitor.extension_counts().clone(),
            rates: monitor.rate_history().clone(),
            live_rates: monitor.live_rates(),
            total: monitor.total_events,
            lost: monitor.total_lost,
            uptime: monitor.uptime().as_secs(),
            refresh: true,
        }
    }
}

/// Convert one monitor output into a dashboard event. `None` for response
/// actions, which the dashboard does not list (they stay in the audit log).
fn event_from_output(output: Output) -> Option<DashboardEvent> {
    match output {
        Output::Event(ev) => Some(DashboardEvent {
            ts: format_ktime(ev.ts_ns),
            kind: format!("{:?}", ev.kind),
            pid: ev.pid,
            comm: ev.comm,
            file: ev.file,
            is_alert: false,
            opens: 0,
            score: 0,
            early: false,
            reasons: Vec::new(),
            memlp: None,
        }),
        Output::Alert(a) => Some(DashboardEvent {
            ts: a.ts,
            kind: "Alert".into(),
            pid: a.pid,
            comm: a.comm,
            file: None,
            is_alert: true,
            opens: a.opens,
            score: a.score,
            early: a.early,
            reasons: a.reasons,
            memlp: a.memlp,
        }),
        Output::Action(_) => None,
    }
}

/// Build the next snapshot from the monitor's pending output, or `None` when
/// there is nothing new to send. `last_heavy` is the timestamp of the last
/// heavy snapshot (updated in place).
pub fn next_snapshot(
    monitor: &mut Monitor,
    last_heavy: &mut Option<Instant>,
) -> Option<DashboardSnapshot> {
    // Talus's own process shows up in the eBPF stream (licence checks, update
    // probes, etc.). Drop its plain events so the dashboard does not spam its
    // own log; alerts on the agent itself are still surfaced.
    let self_pid = std::process::id();
    let mut events: Vec<DashboardEvent> = monitor
        .poll()
        .into_iter()
        .filter_map(event_from_output)
        .filter(|ev| ev.is_alert || ev.pid != self_pid)
        .collect();
    // Cap the number of events in each snapshot to prevent render stalls when
    // the monitor has accumulated a backlog (e.g. 10K+ events per 33ms cycle
    // during find/pacman scans). Only the most recent events are kept.
    if events.len() > SNAPSHOT_EVENT_CAP {
        let skip = events.len() - SNAPSHOT_EVENT_CAP;
        events.drain(..skip);
    }
    let refresh = last_heavy.is_none_or(|t| t.elapsed() >= HEAVY_REFRESH);
    // A light snapshot is sent on every poll even without new events: it
    // carries the live rate sample so the RATES strip keeps moving at rest.
    if refresh {
        *last_heavy = Some(Instant::now());
        Some(DashboardSnapshot::heavy(events, monitor))
    } else {
        Some(DashboardSnapshot::light(events, monitor))
    }
}

/// Start the poll thread that owns `monitor` and feeds snapshots to the UI.
///
/// The thread stops when the receiver is dropped (the UI has exited) or when
/// the monitor stops producing output; the returned handle can be joined after
/// the UI loop ends.
///
/// # Errors
///
/// Returns an error if the OS refuses to spawn the poll thread.
pub fn spawn_feed(
    mut monitor: Monitor,
) -> std::io::Result<(JoinHandle<()>, Receiver<DashboardSnapshot>)> {
    let (tx, rx) = mpsc::channel::<DashboardSnapshot>();
    let mut last_heavy: Option<Instant> = None;
    let handle = thread::Builder::new()
        .name("poll".into())
        .spawn(move || loop {
            if let Some(snapshot) = next_snapshot(&mut monitor, &mut last_heavy) {
                if tx.send(snapshot).is_err() {
                    break;
                }
            }
            thread::sleep(POLL_INTERVAL);
        })?;
    Ok((handle, rx))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_keep_the_documented_cadence() {
        assert_eq!(SNAPSHOT_EVENT_CAP, 1000);
        assert!(HEAVY_REFRESH >= Duration::from_secs(1));
        assert!(POLL_INTERVAL <= Duration::from_millis(500));
    }
}
