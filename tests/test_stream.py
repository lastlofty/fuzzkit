from fuzzkit.runner.stream import WorkerLogParser


def test_parses_progress_lines():
    parser = WorkerLogParser()
    parser.feed("#1\tINITED cov: 3 ft: 4 corp: 1/1b lim: 4096 exec/s: 0 rss: 48Mb", 0.1)
    parser.feed("#2\tNEW    cov: 8 ft: 12 corp: 3/2Kb lim: 4096 exec/s: 25 rss: 50Mb", 0.6)
    parser.feed("#3\tREDUCE cov: 8 ft: 12 corp: 2/1Kb lim: 4096 exec/s: 30 rss: 51Mb", 1.1)
    parser.feed("#4\tDONE   cov: 8 ft: 12 corp: 2/1Kb lim: 4096 exec/s: 31 rss: 51Mb", 1.6)

    assert parser.max_cov == 8
    assert parser.max_ft == 12
    assert parser.max_execs == 4
    assert parser.max_corp_entries == 3
    assert parser.max_corp_size == 2 * 1024
    assert parser.max_eps == 31
    assert parser.execs == 4
    assert [p["execs"] for p in parser.timeline] == [1, 2, 3, 4]
    assert parser.timeline[1] == {
        "t": 0.6,
        "execs": 2,
        "cov": 8,
        "ft": 12,
        "exec_per_sec": 25,
        "corpus_entries": 3,
        "corpus_bytes": 2048,
    }


def test_fields_are_carried_forward_when_absent():
    parser = WorkerLogParser()
    parser.feed("#10 NEW cov: 20 ft: 30 corp: 5/3Kb lim: 100 exec/s: 40 rss: 1Mb", 1.0)
    parser.feed("#20 DONE", 2.0)  # no fields at all
    assert parser.timeline[-1]["cov"] == 20
    assert parser.timeline[-1]["ft"] == 30
    assert parser.timeline[-1]["corpus_entries"] == 5
    assert parser.timeline[-1]["exec_per_sec"] == 40
    assert parser.max_cov == 20


def test_size_units():
    parser = WorkerLogParser()
    parser.feed("#1 NEW cov: 1 ft: 1 corp: 1/512b exec/s: 5 rss: 1Mb", 0.1)
    parser.feed("#2 NEW cov: 1 ft: 1 corp: 2/3kb exec/s: 5 rss: 1Mb", 0.2)
    parser.feed("#3 NEW cov: 1 ft: 1 corp: 3/4Mb exec/s: 5 rss: 1Mb", 0.3)
    parser.feed("#4 NEW cov: 1 ft: 1 corp: 4/1Gb exec/s: 5 rss: 1Mb", 0.4)
    assert parser.max_corp_size == 1024**3
    assert [p["corpus_bytes"] for p in parser.timeline] == [
        512,
        3 * 1024,
        4 * 1024**2,
        1024**3,
    ]


def test_monotonic_after_worker_restart():
    parser = WorkerLogParser()
    parser.feed("#100 NEW cov: 50 ft: 70 corp: 10/9Kb lim: 4096 exec/s: 100 rss: 30Mb", 1.0)
    # Restarted worker starts from a fresh process with lower counters
    parser.feed("#1\tINITED cov: 3 ft: 4 corp: 1/1b lim: 4096 exec/s: 0 rss: 48Mb", 1.1)
    parser.feed("#5\tNEW    cov: 12 ft: 20 corp: 2/1Kb lim: 4096 exec/s: 20 rss: 48Mb", 1.5)
    assert parser.max_cov == 50
    assert parser.max_ft == 70
    assert parser.max_corp_entries == 10
    assert parser.max_corp_size == 9 * 1024
    assert parser.max_eps == 100
    assert [p["cov"] for p in parser.timeline] == [50, 50, 50]


def test_stats_and_done_lines():
    parser = WorkerLogParser()
    parser.feed("stat::number_of_executed_units: 1234", 1.0)
    parser.feed("stat::average_exec_per_sec: 617", 1.0)
    parser.feed("stat::new_units_added: 7", 1.0)
    parser.feed("stat::peak_rss_mb: 64", 1.0)
    parser.feed("Done 1234 runs in 2 second(s)", 2.0)
    assert parser.execs == 1234
    assert parser.exec_per_sec == 617
    assert parser.done_runs == 1234
    assert parser.done_seconds == 2
    data = parser.as_dict()
    assert data["peak_rss_mb"] == 64.0
    assert data["new_units_added"] == 7.0
    assert data["execs"] == 1234
    assert data["exec_per_sec"] == 617


def test_exec_per_sec_fallbacks():
    parser = WorkerLogParser()
    parser.feed("#5 NEW cov: 1 ft: 1 corp: 1/1b exec/s: 0 rss: 1Mb", 0.2)
    parser.feed("Done 10 runs in 2 second(s)", 2.0)
    # No positive exec/s seen: use Done runs/seconds
    assert parser.exec_per_sec == 5
    data = parser.as_dict()
    assert all(point["exec_per_sec"] == 5 for point in data["timeline"])

    fresh = WorkerLogParser()
    fresh.feed("stat::number_of_executed_units: 30", 0.5)
    assert fresh.exec_per_sec == 0
    assert fresh.exec_per_sec_with(duration=1.5) == 20
    data = fresh.as_dict(duration=1.5)
    assert data["exec_per_sec"] == 20


def test_duration_fallback_fills_zero_exec_per_sec():
    parser = WorkerLogParser()
    parser.feed("#8 NEW cov: 2 ft: 2 corp: 1/1b exec/s: 0 rss: 1Mb", 0.4)
    data = parser.as_dict(duration=0.8)
    assert data["exec_per_sec"] == 10
    assert data["timeline"][0]["exec_per_sec"] == 10


def test_non_matching_lines_are_ignored():
    parser = WorkerLogParser()
    for line in (
        "INFO: Seed: 1",
        "INFO: Loaded 1 modules (10 inline 8-bit counters): 10 [0x1, 0x2)",
        "==12== ERROR: libFuzzer: fuzz target exited",
        "SUMMARY: libFuzzer: fuzz target exited",
        "  File \"/fuzz/harness.py\", line 21, in TestOneInput",
        "#notaprogress",
        "stat::weird_key: nan?",
    ):
        parser.feed(line, 0.1)
    assert parser.timeline == []
    assert parser.execs == 0
    assert parser.max_cov == 0
    assert parser.exec_per_sec == 0


def test_timeline_is_bounded():
    parser = WorkerLogParser(max_timeline=3)
    for i in range(1, 10):
        parser.feed(f"#{i} NEW cov: {i} ft: 1 corp: 1/1b exec/s: 10 rss: 1Mb", float(i))
    assert len(parser.timeline) <= 3
    assert parser.timeline[-1]["execs"] == 9
    assert parser.max_execs == 9


def test_restarted_attempts_accumulate_stats():
    parser = WorkerLogParser()
    parser.start_attempt()
    parser.feed("#5 NEW cov: 2 ft: 2 corp: 1/1b lim: 4096 exec/s: 10 rss: 1Mb", 0.1)
    parser.feed("stat::number_of_executed_units: 5", 0.2)
    parser.feed("stat::new_units_added: 2", 0.2)
    parser.feed("stat::peak_rss_mb: 30", 0.2)
    parser.feed("stat::average_exec_per_sec: 8", 0.2)
    assert parser.execs == 5
    parser.finish_attempt()

    parser.start_attempt()
    parser.feed("#4 NEW cov: 3 ft: 4 corp: 2/2Kb lim: 4096 exec/s: 12 rss: 2Mb", 1.2)
    parser.feed("stat::number_of_executed_units: 4", 1.3)
    parser.feed("stat::new_units_added: 3", 1.3)
    parser.feed("stat::peak_rss_mb: 50", 1.3)
    parser.feed("stat::average_exec_per_sec: 9", 1.3)
    assert parser.execs == 9  # 5 + 4, no double counting while active
    parser.finish_attempt()

    data = parser.as_dict(duration=1.5)
    assert data["execs"] == 9
    assert data["new_units_added"] == 5.0
    assert data["peak_rss_mb"] == 50.0
    assert data["exec_per_sec"] == 12
    assert data["cov"] == 3
    assert [point["execs"] for point in data["timeline"]] == [5, 9]


def test_start_attempt_finishes_previous_attempt_automatically():
    parser = WorkerLogParser()
    parser.start_attempt()
    parser.feed("stat::number_of_executed_units: 6", 0.2)
    parser.start_attempt()  # previous attempt is closed implicitly
    parser.feed("stat::number_of_executed_units: 4", 0.4)
    parser.finish_attempt()
    assert parser.execs == 10


def test_output_buffer_bounds_untrusted_output():
    from fuzzkit.runner.stream import (
        MAX_CAPTURED_CHARS,
        MAX_CAPTURED_LINES,
        MAX_LOG_LINE_CHARS,
        OutputBuffer,
    )

    buf = OutputBuffer()
    clipped = buf.append("x" * (MAX_LOG_LINE_CHARS + 100))
    assert len(clipped) < MAX_LOG_LINE_CHARS + 20
    assert clipped.endswith("...[truncated]")

    small = OutputBuffer()
    for i in range(MAX_CAPTURED_LINES + 500):
        small.append(f"line {i}")
    assert len(small.lines) <= MAX_CAPTURED_LINES + 1
    assert small.lines[-1] == "...[output truncated]"
    assert len(small.text()) <= MAX_CAPTURED_CHARS + 100


def test_rss_limit_stays_below_small_container_memory():
    from fuzzkit.config import LimitsConfig
    from fuzzkit.runner.stream import Backend

    class DummyBackend(Backend):
        pass

    backend = DummyBackend("/tmp", type("Cfg", (), {"limits": LimitsConfig(memory="16m")})())
    limit = backend.rss_limit_mb(16 * 1024**2)
    assert 0 < limit < 16
