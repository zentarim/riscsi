//! Per-connection NOP-In ping rules (ADR-0148).
//!
//! The connection counts its socket completions here, and the ping clock
//! supplies its ticks. This type does not sleep and does not encode PDUs.

use std::time::Duration;

use riscsi_iscsi::RESERVED_TTT;

/// Default NOP idle interval. Zero sends no NOP-In pings.
pub const DEFAULT_NOP_IDLE_INTERVAL_SECS: u64 = 0;

/// Default NOP response timeout, in whole seconds.
pub const DEFAULT_NOP_RESPONSE_TIMEOUT_SECS: u64 = 30;

/// Target Transfer Tag on the one outstanding NOP-In ping.
pub const NOPIN_PING_TTT: u32 = 1;

/// Target Transfer Tag on a NOP-In that solicits an acknowledgement (ADR-0075).
/// It differs from the ping's, so both can be outstanding and neither answer
/// is taken for the other.
pub const NOPIN_SOLICIT_TTT: u32 = 2;

/// Whole-second NOP settings snapshotted onto a Connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NopConfig {
    pub interval: Duration,
    pub response_timeout: Duration,
}

impl Default for NopConfig {
    fn default() -> Self {
        Self::from_secs(
            DEFAULT_NOP_IDLE_INTERVAL_SECS,
            DEFAULT_NOP_RESPONSE_TIMEOUT_SECS,
        )
        .expect("default NOP response timeout is at least 1")
    }
}

impl NopConfig {
    /// `response_timeout_secs` must be at least 1. An interval of 0 disables pings.
    pub fn from_secs(interval_secs: u64, response_timeout_secs: u64) -> Result<Self, String> {
        if response_timeout_secs < 1 {
            return Err("nop_response_timeout must be at least 1".into());
        }
        Ok(Self {
            interval: Duration::from_secs(interval_secs),
            response_timeout: Duration::from_secs(response_timeout_secs),
        })
    }

    #[must_use]
    pub const fn interval_secs(self) -> u64 {
        self.interval.as_secs()
    }

    #[must_use]
    pub const fn response_timeout_secs(self) -> u64 {
        self.response_timeout.as_secs()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Pings are off.
    Off,
    /// No ping is outstanding: the next goes once the Connection has been
    /// quiet for the idle interval.
    WaitingQuiet,
    /// A ping is outstanding, and the Connection may stay quiet for the
    /// response timeout.
    WaitingResponse,
}

/// What a received NOP-Out means for this Connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NopOutClass {
    /// Real Initiator Task Tag and reserved Target Transfer Tag.
    InitiatorPing { itt: u32 },
    /// Answer to our outstanding NOP-In ping.
    PingAnswer,
    /// Both tags reserved. Counts as activity and gets no NOP-In.
    Activity,
    /// Any other tag combination.
    Reject,
}

/// The tick at which a Connection's wait is over (ADR-0148).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NopDeadline {
    /// No wait runs.
    None,
    /// The first tick that ends the wait.
    By(u64),
}

/// What to do when the wait is over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NopTick {
    Wait,
    SendPing,
    /// Close: the ping went unanswered.
    Unanswered,
    /// Close: a wait for the initiator ran out (ADR-0075).
    WaitOver,
}

/// Ping rules for one Connection. Time is counted in ticks of the Target
/// thread's one-second clock, so a wait of `n` seconds is over on the
/// `n + 1`th tick after it began: at least `n` seconds and less than `n + 1`.
///
/// The Connection counts its socket completions here, and the clock looks at
/// the count on each tick: a Connection whose count has not moved since a
/// tick is quiet from that tick on, whatever it is doing (ADR-0148).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NopPing {
    config: NopConfig,
    phase: Phase,
    /// Socket completions on the Connection, wrapping.
    moved: u32,
    /// `moved` as the clock last saw it. It starts unlike `moved`, so the
    /// first look starts the quiet wait.
    seen: u32,
    /// The tick after which the Connection has had no completion, or on
    /// which the last ping went or was answered.
    quiet_since: u64,
    /// The tick on which a wait for the initiator began. Unlike the ping's
    /// wait, it runs whatever the interval and the Connection do (ADR-0075).
    awaited: Option<u64>,
}

impl NopPing {
    #[must_use]
    pub fn new(config: NopConfig) -> Self {
        let phase = if config.interval.is_zero() {
            Phase::Off
        } else {
            Phase::WaitingQuiet
        };
        Self {
            config,
            phase,
            moved: 0,
            seen: u32::MAX,
            quiet_since: 0,
            awaited: None,
        }
    }

    #[cfg(test)]
    #[must_use]
    pub const fn config(self) -> NopConfig {
        self.config
    }

    #[cfg(test)]
    #[must_use]
    pub const fn ping_outstanding(self) -> bool {
        matches!(self.phase, Phase::WaitingResponse)
    }

    /// How long a ping or a wait for the initiator runs, in whole seconds.
    #[must_use]
    pub const fn response_timeout_secs(&self) -> u64 {
        self.config.response_timeout_secs()
    }

    /// A send or receive on the Connection's socket completed.
    #[inline]
    pub const fn note_moved(&mut self) {
        self.moved = self.moved.wrapping_add(1);
    }

    /// The clock reached tick `now`. A completion since its last look came
    /// after tick `now - 1`, and restarts the ping's current wait from there.
    pub const fn observe(&mut self, now: u64) {
        self.look(now.saturating_sub(1));
    }

    /// A completion the clock has not seen came after tick `since`.
    const fn look(&mut self, since: u64) {
        if self.moved != self.seen {
            self.seen = self.moved;
            self.quiet_since = since;
        }
    }

    /// Start a wait that closes the Connection after the response timeout.
    /// One already running keeps its deadline.
    pub fn begin_wait(&mut self, now: u64) {
        if self.awaited.is_none() {
            self.awaited = Some(now);
        }
    }

    /// End the wait, if one runs. The ping's own wait goes on from here.
    pub fn end_wait(&mut self, now: u64) {
        if self.awaited.take().is_some() {
            self.quiet_since = now;
        }
    }

    /// No ping and no wait runs, so the clock need not look.
    #[must_use]
    pub const fn is_off(&self) -> bool {
        matches!(self.phase, Phase::Off) && self.awaited.is_none()
    }

    #[must_use]
    pub fn deadline(&self) -> NopDeadline {
        if let Some(since) = self.awaited {
            return NopDeadline::By(over(since, self.config.response_timeout));
        }
        match self.wait() {
            Some(after) => NopDeadline::By(over(self.quiet_since, after)),
            None => NopDeadline::None,
        }
    }

    /// The wait is over on tick `now`.
    #[must_use]
    pub fn is_due(&self, now: u64) -> bool {
        matches!(self.deadline(), NopDeadline::By(due) if now >= due)
    }

    /// The Target thread's clock reached tick `now`, which was due when it
    /// ticked. The Connection may have moved on since.
    pub fn on_deadline(&mut self, now: u64) -> NopTick {
        // The clock looked on tick `now`, so what it has not seen came after.
        self.look(now);
        if let Some(since) = self.awaited {
            if now >= over(since, self.config.response_timeout) {
                return NopTick::WaitOver;
            }
            return NopTick::Wait;
        }
        let Some(after) = self.wait() else {
            return NopTick::Wait;
        };
        if now < over(self.quiet_since, after) {
            return NopTick::Wait;
        }
        match self.phase {
            Phase::Off => NopTick::Wait,
            Phase::WaitingQuiet => {
                self.phase = Phase::WaitingResponse;
                self.quiet_since = now;
                NopTick::SendPing
            }
            Phase::WaitingResponse => NopTick::Unanswered,
        }
    }

    #[must_use]
    pub const fn classify(self, itt: u32, ttt: u32) -> NopOutClass {
        if itt != RESERVED_TTT {
            if ttt == RESERVED_TTT {
                NopOutClass::InitiatorPing { itt }
            } else {
                NopOutClass::Reject
            }
        } else if ttt == RESERVED_TTT || ttt == NOPIN_SOLICIT_TTT {
            // A solicit is answered for its ExpStatSN, which is read with every
            // header. The answer can come after the wait ended, so it needs no
            // matching state.
            NopOutClass::Activity
        } else if matches!(self.phase, Phase::WaitingResponse) && ttt == NOPIN_PING_TTT {
            NopOutClass::PingAnswer
        } else {
            NopOutClass::Reject
        }
    }

    /// Matching NOP-Out. The quiet wait for the next ping starts over.
    pub fn on_ping_answered(&mut self, now: u64) {
        self.phase = if self.config.interval.is_zero() {
            Phase::Off
        } else {
            Phase::WaitingQuiet
        };
        self.quiet_since = now;
    }

    /// How long the ping's current wait lasts, or `None` with pings off.
    fn wait(&self) -> Option<Duration> {
        match self.phase {
            Phase::Off => None,
            Phase::WaitingQuiet => Some(self.config.interval),
            Phase::WaitingResponse => Some(self.config.response_timeout),
        }
    }
}

/// The first tick on which a wait of `wait` that began on tick `since` is over.
const fn over(since: u64, wait: Duration) -> u64 {
    since.saturating_add(wait.as_secs()).saturating_add(1)
}

#[cfg(test)]
mod tests;
