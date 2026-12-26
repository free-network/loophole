use serde::{Deserialize, Serialize};

/// Maximum nesting depth of a runtime [`Value`](crate::Value).
///
/// A native stack overflow is an uncatchable signal that aborts the whole
/// process, so no traversal of a `Value` may recurse without bound.
/// Construction is capped at this depth (building `a = [a]` in a loop fails
/// here), and (subnet patch) since arrays and objects are references and a
/// mutation can deepen a value or close a cycle after the fact, every walk of
/// one is iterative or stops at this depth, dropping is iterative, and what
/// is handed to the host is checked to nest no deeper than this.
///
/// Calibrated against the smallest stack this engine ships on: a BEAM dirty-CPU
/// scheduler thread aborts around depth 800, so 64 leaves an order of magnitude
/// of headroom. It also matches `JSON_MAX_DEPTH`, the limit `JSON.parse` has
/// always enforced.
pub const MAX_VALUE_DEPTH: usize = 64;

/// Maximum nesting depth of source syntax (`(`, `[`, `{`, `${`, `<` in type
/// arguments, prefix operators, conditional expressions, labels, and
/// right-leaning `=>` / `**` / `=` chains).
///
/// Parsing, lowering and compiling are all recursive descent. The upstream
/// `oxc_parser` has no recursion guard of its own, so this is enforced by a
/// lexical pre-scan *before* the parser ever sees the source, and again by
/// depth counters in lowering and compilation. A BEAM dirty-CPU scheduler
/// thread aborts inside `oxc` at roughly 384 nested parentheses.
pub const MAX_SYNTAX_DEPTH: usize = 64;

/// Maximum number of *natively recursive* guest calls in flight.
///
/// Synchronous array callbacks (`map`, `filter`, `reduce`, `sort`, `flatMap`,
/// …) run their callback in a nested native `execute` loop, so a callback that
/// calls another array method recurses on the native stack. `max_stack_depth`
/// counts VM frames and is far too coarse for this: 512 nested native loops
/// overflow a 1 MB thread stack long before the frame guard fires.
///
/// Ordinary (non-callback) guest calls do not recurse natively and remain
/// bounded by `max_stack_depth` alone, so this budget only constrains how
/// deeply array callbacks may nest inside one another — 12 is far more than
/// idiomatic code uses (subnet patch 0009: 16 no longer fit a 4 MB stack in an
/// unoptimised build once execute grew), and costs about 100 KB of native stack in a release
/// build (roughly 8 KB per level; an unoptimised build costs ~20x that).
pub const MAX_NATIVE_CALL_DEPTH: usize = 12;

/// (0047) V8's error for a stack that is too deep: a `RangeError`.
pub fn stack_exceeded() -> crate::error::ZapcodeError {
    crate::error::ZapcodeError::RangeError("Maximum call stack size exceeded".to_string())
}

/// Maximum length of a single guest string, in bytes.
///
/// A per-string cap that predates the memory limit and still serves as a cheap
/// first line of defence: it fails a runaway concatenation before any
/// accounting is consulted.
pub const MAX_STRING_BYTES: usize = 10_000_000;

/// (0046) A string past `MAX_STRING_BYTES` (`n` long): past V8's own
/// greatest length (`String::kMaxLength`), V8's `RangeError` (which a
/// script may catch, as node's); else the limit.
pub fn string_too_long(n: usize) -> crate::error::ZapcodeError {
    if n > 536_870_888 {
        crate::error::ZapcodeError::RangeError("Invalid string length".to_string())
    } else {
        crate::error::ZapcodeError::AllocationLimitExceeded
    }
}

/// Maximum accepted source length in bytes.
///
/// A bound on parser work and on the size of the compiled program; the depth
/// guards above bound its shape.
pub const MAX_SOURCE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceLimits {
    /// Hard ceiling on live guest memory, in bytes. Enforced by periodically
    /// measuring the retained size of everything the VM can still reach.
    pub memory_limit_bytes: usize,
    pub time_limit_ms: u64,
    pub max_stack_depth: usize,
    pub max_allocations: usize,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            memory_limit_bytes: 32 * 1024 * 1024, // 32MB
            time_limit_ms: 5000,                  // 5s
            max_stack_depth: 512,
            max_allocations: 100_000,
        }
    }
}

/// Tracks resource usage during execution.
#[derive(Debug, Default)]
pub struct ResourceTracker {
    pub allocations: usize,
    pub current_stack_depth: usize,
    pub peak_stack_depth: usize,
    /// Bytes constructed since the last live-memory audit. Charging is cheap
    /// and approximate; it only decides *when* to run the exact measurement.
    bytes_since_audit: usize,
    /// Live bytes measured by the most recent audit.
    pub last_measured_bytes: usize,
    /// (0042) The segment's CPU time, as `cpu::Budget` counts it.
    budget: std::cell::Cell<Option<cpu::Budget>>,
}

/// (subnet patch 0042) The time limit counts the CPU time of the thread
/// running the segment, not the time of the clock on the wall: a segment's
/// thread waiting for the machine (another process, another run's thread)
/// is not charged for it. The thread's CPU clock is
/// `clock_gettime(CLOCK_THREAD_CPUTIME_ID)` on unix (Linux, macOS),
/// `GetThreadTimes` on Windows (user and kernel time, the scheduler's
/// granularity), the monotonic clock where there is neither (wasm).
///
/// Reading a thread's CPU clock is a system call, so it is read only when
/// the limit could have been reached: a thread's CPU time never runs ahead
/// of the monotonic clock (cheap to read), so until as much time has passed
/// on that as the CPU budget left, the budget can't be spent. Only past that
/// is the CPU clock read, and the next reading is due once the monotonic
/// clock has gone as far as what was left then (a millisecond at least). A
/// thread that never waits reads it a handful of times near the end of its
/// budget; one that waits, when its share of the machine ran out.
///
/// Compilation is no part of a segment: the program's is done before its
/// first one starts, and a host's module (0033: on a thread of its own, once
/// per process) is no script's work; neither is counted.
pub mod cpu {
    use std::time::{Duration, Instant};

    /// The CPU time this thread has used.
    #[cfg(unix)]
    pub fn thread_time() -> Duration {
        let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: `t` is a valid timespec for the call to fill.
        let r = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
        if r != 0 {
            return fallback();
        }
        Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
    }

    /// The CPU time this thread has used (user and kernel).
    #[cfg(windows)]
    pub fn thread_time() -> Duration {
        use windows_sys::Win32::Foundation::FILETIME;
        use windows_sys::Win32::System::Threading::{GetCurrentThread, GetThreadTimes};
        let zero = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
        let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
        // SAFETY: the pseudo-handle of the current thread and four valid FILETIMEs.
        let ok = unsafe { GetThreadTimes(GetCurrentThread(), &mut created, &mut exited, &mut kernel, &mut user) };
        if ok == 0 {
            return fallback();
        }
        let ticks = |f: FILETIME| (u64::from(f.dwHighDateTime) << 32) | u64::from(f.dwLowDateTime);
        // 100-nanosecond ticks.
        Duration::from_nanos((ticks(kernel) + ticks(user)).saturating_mul(100))
    }

    /// Where a thread has no CPU clock: the monotonic one's time.
    #[cfg(not(any(unix, windows)))]
    pub fn thread_time() -> Duration {
        fallback()
    }

    fn fallback() -> Duration {
        use std::sync::OnceLock;
        static EPOCH: OnceLock<Instant> = OnceLock::new();
        EPOCH.get_or_init(Instant::now).elapsed()
    }

    /// A budget of CPU time from now, for this thread.
    #[derive(Debug, Clone, Copy)]
    pub struct Budget {
        /// The thread's CPU time when it started.
        start: Duration,
        limit: Duration,
        /// Before this the budget can't be spent: no need to read the CPU
        /// clock (`None`: a limit past the monotonic clock's range).
        next: Option<Instant>,
        spent: bool,
    }

    impl Budget {
        pub fn new(limit: Duration) -> Self {
            Budget { start: thread_time(), limit, next: Instant::now().checked_add(limit), spent: false }
        }

        /// Whether more CPU time than the limit has been used (it stays so).
        #[inline]
        pub fn spent(&mut self) -> bool {
            if self.spent {
                return true;
            }
            let Some(next) = self.next else { return false };
            let now = Instant::now();
            if now < next {
                return false;
            }
            let used = thread_time().saturating_sub(self.start);
            if used > self.limit {
                self.spent = true;
                return true;
            }
            self.next = now.checked_add((self.limit - used).max(Duration::from_millis(1)));
            false
        }
    }
}

impl ResourceTracker {
    /// A segment starts on this thread: its CPU time is counted from now
    /// against `time_limit_ms`.
    pub fn start(&mut self, limits: &ResourceLimits) {
        self.budget.set(Some(cpu::Budget::new(std::time::Duration::from_millis(limits.time_limit_ms))));
    }

    /// Fails once the segment's thread has used more CPU time than the limit.
    #[inline]
    pub fn check_time(&self, _limits: &ResourceLimits) -> crate::error::Result<()> {
        if let Some(mut b) = self.budget.get() {
            let spent = b.spent();
            self.budget.set(Some(b));
            if spent {
                return Err(crate::ZapcodeError::TimeLimitExceeded);
            }
        }
        Ok(())
    }

    pub fn check_stack(&self, limits: &ResourceLimits) -> crate::error::Result<()> {
        if self.current_stack_depth > limits.max_stack_depth {
            return Err(crate::ZapcodeError::StackOverflow(self.current_stack_depth));
        }
        Ok(())
    }

    /// (0047) A frame more, within `max_stack_depth`: else none, and V8's
    /// `RangeError` (a script may catch it, as node's; recursing again
    /// meets the same limit, so the frames never go past it).
    pub fn enter_frame(&mut self, limits: &ResourceLimits) -> crate::error::Result<()> {
        self.push_frame();
        if self.current_stack_depth > limits.max_stack_depth {
            self.pop_frame();
            return Err(stack_exceeded());
        }
        Ok(())
    }

    pub fn track_allocation(&mut self, limits: &ResourceLimits) -> crate::error::Result<()> {
        self.track_allocations(limits, 1)
    }

    pub fn track_allocations(
        &mut self,
        limits: &ResourceLimits,
        count: usize,
    ) -> crate::error::Result<()> {
        let allocations = self
            .allocations
            .checked_add(count)
            .ok_or(crate::ZapcodeError::AllocationLimitExceeded)?;
        if allocations > limits.max_allocations {
            return Err(crate::ZapcodeError::AllocationLimitExceeded);
        }
        self.allocations = allocations;
        Ok(())
    }

    /// Refuse an allocation of `bytes` that cannot possibly fit under the limit,
    /// *before* it is made. Guards the count-driven builtins (`repeat`, `fill`,
    /// `padStart`, …) where one instruction can ask for gigabytes.
    pub fn check_alloc_request(
        &self,
        bytes: usize,
        limits: &ResourceLimits,
    ) -> crate::error::Result<()> {
        if bytes > limits.memory_limit_bytes {
            return Err(crate::ZapcodeError::MemoryLimitExceeded(format!(
                "allocation of {} bytes exceeds the {} byte memory limit",
                bytes, limits.memory_limit_bytes
            )));
        }
        Ok(())
    }

    /// Record that `bytes` of value data were just constructed. Returns `true`
    /// when enough has accumulated that the caller should run a live-memory
    /// audit (the accurate, sharing-aware measurement).
    pub fn charge_bytes(&mut self, bytes: usize, limits: &ResourceLimits) -> bool {
        self.bytes_since_audit = self.bytes_since_audit.saturating_add(bytes);
        // Audit once per quarter-limit of construction. Between audits the VM
        // can therefore overshoot by at most a quarter of the limit plus one
        // single allocation, which `check_alloc_request` bounds by the limit.
        self.bytes_since_audit > limits.memory_limit_bytes / 4
    }

    /// Record the result of a live-memory audit and fail if it exceeds the cap.
    pub fn record_audit(
        &mut self,
        live_bytes: usize,
        limits: &ResourceLimits,
    ) -> crate::error::Result<()> {
        self.bytes_since_audit = 0;
        self.last_measured_bytes = live_bytes;
        if live_bytes > limits.memory_limit_bytes {
            return Err(crate::ZapcodeError::MemoryLimitExceeded(format!(
                "{} bytes live exceeds the {} byte limit",
                live_bytes, limits.memory_limit_bytes
            )));
        }
        Ok(())
    }

    pub fn push_frame(&mut self) {
        self.current_stack_depth += 1;
        if self.current_stack_depth > self.peak_stack_depth {
            self.peak_stack_depth = self.current_stack_depth;
        }
    }

    pub fn pop_frame(&mut self) {
        self.current_stack_depth = self.current_stack_depth.saturating_sub(1);
    }
}
