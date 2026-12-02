"""Orchestration: walk the filesystem, read files, run the scansecret-core engine.

Concurrency model mirrors smb-sharesift's: I/O (open+read, which releases the
GIL) happens on a small thread pool; CPU-bound detection (regex/entropy/
extraction) optionally happens on a process pool via ``scansecret_core.worker``
(the same process-pool helper sharesift uses), each process holding its own
compiled copy of the ruleset. ``--procs 0`` runs detection in-process instead
(fine for small/medium scans; avoids the one-time process-pool startup cost).
"""

from __future__ import annotations

import os
import socket
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutTimeout
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Sequence

from scansecret_core import worker
from scansecret_core.detectors.engine import Engine, FileCtx, Finding

from .report import Sink
from scansecret_core.adapters.filesystem import WalkEntry, Walker, WalkStats

SEV_ORDER = ("critical", "high", "medium", "low", "info")
_SEV_RANK = {s: i for i, s in enumerate(reversed(SEV_ORDER))}  # info=0 .. critical=4


@dataclass
class ScanOptions:
    threads: int = 8
    procs: int = 0  # detection worker processes; 0 = in-process
    exclude: Sequence[str] = ()
    use_gitignore: bool = True
    follow_symlinks: bool = False
    max_depth: int = 100
    max_files: int = 2_000_000
    max_total_bytes: int = 0
    min_severity: str = "low"
    min_confidence: float = 0.0
    max_time: int = 0
    file_timeout: float = 20.0  # 0 = unlimited; see Scanner.run()'s docstring note on this


@dataclass
class Stats:
    lock: threading.Lock = field(default_factory=threading.Lock)
    files_queued: int = 0
    files_done: int = 0
    bytes_read: int = 0
    errors: int = 0
    denied: int = 0
    timed_out: int = 0
    findings: dict = field(default_factory=lambda: {s: 0 for s in SEV_ORDER})


def _read_limited(path: str, limit: int) -> Optional[bytes]:
    """Read up to ``limit`` bytes; ``None`` means "could not read" (permission
    denied, broken symlink target, vanished between stat and open, ...) -
    the caller skips the file and keeps going, it never aborts the scan."""
    try:
        with open(path, "rb") as fh:
            return fh.read(limit)
    except (PermissionError, FileNotFoundError, IsADirectoryError, OSError):
        return None


class Scanner:
    def __init__(
        self,
        root: str,
        engine: Engine,
        sink: Sink,
        opts: ScanOptions,
        on_finding: Optional[Callable[[Finding], None]] = None,
        engine_spec: Optional[dict] = None,
    ):
        self.root = os.path.abspath(root)
        self.host = socket.gethostname()
        self.share = os.path.basename(self.root.rstrip(os.sep)) or self.root
        self.engine = engine
        self.sink = sink
        self.opts = opts
        self.on_finding = on_finding
        self.stats = Stats()
        self._min_rank = _SEV_RANK[opts.min_severity]
        self.stop = threading.Event()
        self.abort_reason = ""
        self.walk_stats: WalkStats = WalkStats()
        self.engine_spec = engine_spec
        self._pool = None

    def _emit(self, f: Finding) -> None:
        if _SEV_RANK[f.severity] < self._min_rank or f.confidence < self.opts.min_confidence:
            return
        with self.stats.lock:
            self.stats.findings[f.severity] += 1
        self.sink.add(f)
        if self.on_finding is not None:
            self.on_finding(f)

    def _detect(self, ctx: FileCtx, data: bytes, head, full_ok: bool) -> List[Finding]:
        pool = self._pool
        if pool is not None:
            try:
                return pool.submit(worker.detect, ctx, data, head, full_ok).result()
            except Exception:  # BrokenProcessPool etc.: degrade to in-process for the rest of the run
                pool.shutdown(wait=False, cancel_futures=True)
                self._pool = None
        return worker.run(self.engine, ctx, data, head, full_ok)

    def _handle(self, entry: WalkEntry) -> None:
        if self.stop.is_set():
            return
        ctx = FileCtx(self.host, self.share, entry.relpath, entry.size, entry.mtime)
        engine = self.engine
        try:
            d = engine.classify_path(ctx)
            if d.discard:
                return
            wants_read = (d.scan and entry.size > 0) or d.needs_head or d.needs_full
            if d.flags and not wants_read:
                for f in engine.path_findings(ctx, d):
                    self._emit(f)
                return
            if not wants_read:
                if d.flags:
                    for f in engine.path_findings(ctx, d):
                        self._emit(f)
                return
            if d.scan and entry.size > 0:
                limit = min(entry.size, d.max_size) if d.max_size else entry.size
            elif d.needs_full:
                limit = min(entry.size, 2_000_000)
            elif d.needs_head:
                limit = 64
            else:
                limit = 0
            if limit <= 0:
                return
            data = _read_limited(entry.abspath, limit)
            if data is None:
                with self.stats.lock:
                    self.stats.denied += 1
                return
            with self.stats.lock:
                self.stats.bytes_read += len(data)
            head = data[:64] if data else None
            full_ok = d.needs_full and len(data) == entry.size
            for f in self._detect(ctx, data, head, full_ok):
                self._emit(f)
        except Exception:
            with self.stats.lock:
                self.stats.errors += 1
        finally:
            with self.stats.lock:
                self.stats.files_done += 1

    def run(self) -> None:
        deadline = time.time() + self.opts.max_time if self.opts.max_time else None
        if self.engine_spec and self.opts.procs > 0:
            import multiprocessing as mp
            from concurrent.futures import ProcessPoolExecutor

            self._pool = ProcessPoolExecutor(
                max_workers=self.opts.procs, mp_context=mp.get_context("spawn"),
                initializer=worker.init, initargs=(self.engine_spec["load"], self.engine_spec["opts"]),
            )
        walker = Walker(
            self.root, exclude=self.opts.exclude, use_gitignore=self.opts.use_gitignore,
            follow_symlinks=self.opts.follow_symlinks, max_depth=self.opts.max_depth,
            max_files=self.opts.max_files, max_total_bytes=self.opts.max_total_bytes,
        )
        # A single adversarial file (e.g. a highly-compressible Office/PDF member
        # that inflates right up to scansecret-core's own internal decompression
        # cap) can cost the engine's extraction/regex step tens of seconds of CPU
        # for one file - that cap bounds memory, not time. Python can't preempt a
        # thread mid-regex, so "slow" here means "we stop *waiting* on it", not
        # "we kill it": the pool keeps it in the background on one worker slot
        # while the rest of the scan continues on the other threads, and overall
        # progress/exit is never blocked on it past ``file_timeout`` (or forever,
        # via the outer ``--max-time``/Ctrl-C). This is why the pool is shut down
        # with ``wait=False`` below rather than via a ``with`` block (whose
        # ``__exit__`` would do a blocking ``shutdown(wait=True)`` and defeat the
        # whole point).
        pool = ThreadPoolExecutor(max_workers=max(1, self.opts.threads))
        timeout = self.opts.file_timeout or None
        try:
            # Bounded submission window: the walker can enumerate files far faster
            # than they're scanned, so submitting every future up front (or only
            # draining them after the whole tree is walked) would let a huge
            # directory tree queue millions of pending Future objects in memory.
            # Keeping only a small multiple of the thread count in flight caps
            # that regardless of tree size.
            window = max(1, self.opts.threads) * 4
            pending: List = []
            for entry in walker.walk():
                if self.stop.is_set():
                    break
                if deadline and time.time() > deadline:
                    self.abort_reason = f"stopped: --max-time of {self.opts.max_time}s reached; reports contain partial results."
                    self.stop.set()
                    break
                with self.stats.lock:
                    self.stats.files_queued += 1
                pending.append(pool.submit(self._handle, entry))
                if len(pending) >= window:
                    done, pending = pending[:window // 2], pending[window // 2:]
                    self._await(done, timeout)
            self._await(pending, timeout)
        except KeyboardInterrupt:
            self.abort_reason = "interrupted (Ctrl-C); reports contain partial results."
            self.stop.set()
            raise
        finally:
            self.walk_stats = walker.stats
            pool.shutdown(wait=False, cancel_futures=True)
            if self._pool is not None:
                self._stop_process_pool()
            if walker.stats.cap_hit and not self.abort_reason:
                self.abort_reason = "stopped: a walk safety cap (--max-files/--max-total-size) was reached; reports contain partial results."

    def _stop_process_pool(self) -> None:
        """Shut the detection process pool down without waiting, then make sure
        its worker processes actually exit. ``shutdown(wait=False)`` only asks
        the pool's management thread to stop them; the CLI then leaves via
        ``os._exit`` (see ``cli.run``), which kills that thread first, so the
        workers were left behind as orphans holding the parent's stdout/stderr
        open - anything reading scansecret's output through a pipe
        (``| tee``, ``subprocess.run(capture_output=True)``, CI) then hung."""
        pool, self._pool = self._pool, None
        if pool is None:
            return
        procs = list((getattr(pool, "_processes", None) or {}).values())
        pool.shutdown(wait=False, cancel_futures=True)
        for p in procs:
            try:
                p.terminate()
            except Exception:  # already gone
                pass
        for p in procs:
            try:
                p.join(timeout=2)
                if p.is_alive():
                    p.kill()
            except Exception:
                pass

    def _await(self, futs: List, timeout: Optional[float]) -> None:
        for f in futs:
            try:
                f.result(timeout=timeout)
            except FutTimeout:
                with self.stats.lock:
                    self.stats.errors += 1
                    self.stats.timed_out += 1
                # Deliberately not cancelling/waiting further: the thread behind
                # this future keeps running to completion on its own (findings it
                # produces are still recorded via self._emit when it eventually
                # finishes), but we stop letting it hold up the rest of the scan.
            except Exception:
                with self.stats.lock:
                    self.stats.errors += 1
