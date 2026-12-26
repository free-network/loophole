//! (subnet patch 0042) The time limit is the thread's CPU time. Apart from
//! `subnet_patches.rs`: busy threads competing for the machine here would
//! slow its tests (each test binary runs alone).

use zapcode_core::{ResourceLimits, ZapcodeRun};

#[test]
fn a_budget_counts_the_threads_cpu_time() {
    // (0042) The time limit is the thread's CPU time: waiting spends none
    // of it, computing does.
    use std::time::{Duration, Instant};
    use zapcode_core::sandbox::cpu::{thread_time, Budget};
    let before = thread_time();
    let mut b = Budget::new(Duration::from_millis(30));
    std::thread::sleep(Duration::from_millis(120));
    assert!(!b.spent());
    assert!(thread_time() - before < Duration::from_millis(30), "{:?}", thread_time() - before);
    let started = Instant::now();
    while !b.spent() {
        assert!(started.elapsed() < Duration::from_secs(120));
    }
    assert!(thread_time() - before >= Duration::from_millis(30));
    // Spent, it stays so.
    assert!(b.spent());
}

#[test]
fn a_segment_computes_for_its_cpu_time_on_a_busy_machine() {
    // (0042) Every core contended by busy threads, a segment's thread gets
    // its share of the machine only, and the wall clock runs ahead of its
    // CPU time; the limit lets it compute for as long as the limit says
    // (a limit by the wall clock would stop it after less). A regexp's
    // match is cut short by the same measure.
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Duration;
    use zapcode_core::sandbox::cpu::thread_time;
    let stop = Arc::new(AtomicBool::new(false));
    let n = std::thread::available_parallelism().map_or(4, |n| n.get()) * 2;
    let busy: Vec<_> = (0..n)
        .map(|_| {
            let stop = stop.clone();
            std::thread::spawn(move || {
                let mut x = 0u64;
                while !stop.load(Ordering::Relaxed) {
                    x = std::hint::black_box(x.wrapping_add(1));
                }
            })
        })
        .collect();
    let mut used = vec![];
    for code in ["let i = 0; while (true) { i++; }", r#"/^(a+)+$/.test("a".repeat(40) + "b")"#] {
        let limits = ResourceLimits { time_limit_ms: 150, ..ResourceLimits::default() };
        let run = ZapcodeRun::new(code.to_string(), vec![], vec![], limits).unwrap();
        let before = thread_time();
        let r = run.run_simple();
        used.push(thread_time() - before);
        assert!(matches!(r, Err(zapcode_core::ZapcodeError::TimeLimitExceeded)), "{code}: {r:?}");
    }
    stop.store(true, Ordering::Relaxed);
    for b in busy {
        b.join().unwrap();
    }
    for u in used {
        assert!(u >= Duration::from_millis(150), "{u:?}");
    }
}
