# ADR 0001: Atheris fuzzing inside a hardened Docker sandbox

- Status: accepted
- Date: 2026-12-27

## Context

Fuzzkit needs coverage-guided fuzzing for Python and must execute untrusted
code (the target under test) that can crash, hang, exhaust memory or attempt to
write to disk / the network.  Atheris provides the instrumentation and the
libFuzzer engine.  Atheris ships pre-built wheels only for x86_64 Linux, so
macOS arm64 hosts (and any host that wants ASan/UBSan for C extensions) must
compile it from source.

## Decision

1. Use Atheris **3.0.0** pinned in `fuzzkit/runner/docker.py`.  On non-x86_64
   hosts or when sanitizers are enabled the generated Dockerfile installs
   `clang`, `libc6-dev` and the libclang runtime package, builds Atheris with
   `CC=clang CXX=clang++`, and configures `-fsanitize=address,undefined` plus
   matching `ASAN_OPTIONS` / `UBSAN_OPTIONS`.
2. Run every worker in its own Docker container created through the Docker
   SDK (falling back to the `docker build` CLI if the SDK streaming builder
   fails).  The image tag is content-addressed over the Dockerfile, fuzzkit
   version, Python version, sanitizer settings and dependency manifests, so
   edits to project source do not rebuild the image but dependency changes do.
3. Harden every container: non-root user `10001:10001`, `network_disabled`,
   read-only root filesystem, read-only project mount at `/src/project`,
   `tmpfs` at `/tmp`, dropped capabilities, `no-new-privileges`, memory/swap
   limits, `nano_cpus`, `pids_limit=256`, and a wall-clock timer that kills
   wedged containers.  Only the per-worker corpus and output directories are
   mounted read-write.
4. Run the generated harness as `python /fuzz/harness.py` with libFuzzer flags
   (`-max_total_time`, `-seed`, `-timeout`, `-rss_limit_mb`,
   `-artifact_prefix=/work/out/`, `-print_final_stats=1`).  Crash classification
   is done by Fuzzkit's triage, not by the container's exit code alone.
5. Keep a `local` subprocess backend for development hosts without Docker and
   for fast CI smoke checks.  It runs the same harness with a local Python that
   has Atheris installed, but provides **no** sandbox isolation.  The default
   `auto` backend selects Docker whenever the daemon answers and falls back to
   local with a warning otherwise.

## Consequences

- Cross-platform usage works, including Apple Silicon, at the cost of a
  one-time clang/Atheris compile inside the image build.
- Fuzzing can run with `--backend docker` from any host with a Docker daemon;
  no host-side Atheris installation is required.
- Tests tagged `docker` need a running daemon; unit tests stay fast and do not
  import Docker at all.
