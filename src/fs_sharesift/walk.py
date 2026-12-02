"""Recursive filesystem walker: gitignore-style excludes, symlink-loop safety,
size/count caps, and resilience to permission errors and broken links.

Kept dependency-free and separate from ``sharesift_core`` (which has no
filesystem-walking concept of its own - it classifies/scans *bytes* already
read from somewhere) and from ``scanner.py`` (which drives the engine) so the
walking policy can be tested in isolation.
"""

from __future__ import annotations

import fnmatch
import os
import stat
from dataclasses import dataclass, field
from typing import Iterator, List, Optional, Sequence

DEFAULT_EXCLUDE_DIRS = (
    ".git", ".hg", ".svn", "__pycache__", "node_modules", ".venv", "venv",
    ".tox", ".mypy_cache", ".pytest_cache", "site-packages",
)

GITIGNORE_FILENAME = ".gitignore"


@dataclass
class WalkEntry:
    """One regular file found by the walker, ready to hand to the engine."""

    abspath: str
    relpath: str  # posix-style, relative to the scan root
    size: int
    mtime: float
    is_symlink: bool


@dataclass
class WalkStats:
    dirs_visited: int = 0
    files_seen: int = 0
    files_skipped_excluded: int = 0
    files_skipped_error: int = 0
    dirs_skipped_symlink: int = 0
    dirs_skipped_loop: int = 0
    bytes_seen: int = 0
    cap_hit: bool = False


def _compile_patterns(patterns: Sequence[str]) -> List[str]:
    """Normalise a list of gitignore-ish glob patterns (both ``--exclude`` and
    ``.gitignore`` lines land here). Not a full gitignore implementation
    (no ``!`` negation, no anchored-vs-unanchored distinction beyond a
    leading slash) - good enough for "skip this directory/these files"."""
    out = []
    for p in patterns:
        p = p.strip()
        if not p or p.startswith("#"):
            continue
        out.append(p)
    return out


_GITIGNORE_MAX_BYTES = 1_000_000  # a legitimate .gitignore is never close to this
_GITIGNORE_MAX_LINES = 10_000


def _load_gitignore(path: str) -> List[str]:
    """A directory being scanned is attacker-influenced input, so a
    ``.gitignore`` found while walking gets the same "don't let a hostile file
    make us do unbounded work" treatment as anything else read from disk."""
    try:
        if os.path.getsize(path) > _GITIGNORE_MAX_BYTES:
            return []
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = []
            for i, line in enumerate(fh):
                if i >= _GITIGNORE_MAX_LINES:
                    break
                lines.append(line)
            return _compile_patterns(lines)
    except OSError:
        return []


def _matches_any(name: str, relpath: str, patterns: Sequence[str]) -> bool:
    posix_rel = relpath.replace(os.sep, "/")
    for pat in patterns:
        pat = pat.rstrip("/")
        if not pat:
            continue
        if pat.startswith("/"):
            # anchored to the scan root
            if fnmatch.fnmatch(posix_rel, pat.lstrip("/")):
                return True
        else:
            if fnmatch.fnmatch(name, pat) or fnmatch.fnmatch(posix_rel, pat) or fnmatch.fnmatch(posix_rel, f"*/{pat}"):
                return True
    return False


class Walker:
    """Walks ``root``, yielding :class:`WalkEntry` for every regular file that
    survives the exclude list and size caps.

    Symlink safety: a symlinked *directory* is never descended into unless
    ``follow_symlinks=True``, in which case a (st_dev, st_ino) set is tracked
    across the whole walk so a cycle (``a/loop -> a``) terminates instead of
    recursing forever. A symlinked *file* is always just read normally (it
    resolves to whatever it resolves to - that is ordinary file reading, not
    a path-traversal bug, and finding where a secret-laden symlink points is
    useful pentest signal).
    """

    def __init__(
        self,
        root: str,
        exclude: Sequence[str] = (),
        use_gitignore: bool = True,
        follow_symlinks: bool = False,
        max_depth: int = 100,
        max_files: int = 2_000_000,
        max_total_bytes: int = 0,  # 0 = unlimited
        exclude_dirs: Sequence[str] = DEFAULT_EXCLUDE_DIRS,
    ):
        self.root = os.path.abspath(root)
        self.exclude = _compile_patterns(exclude)
        self.use_gitignore = use_gitignore
        self.follow_symlinks = follow_symlinks
        self.max_depth = max_depth
        self.max_files = max_files
        self.max_total_bytes = max_total_bytes
        self.exclude_dirs = set(exclude_dirs)
        self.stats = WalkStats()
        self._visited_dirs = set()  # (st_dev, st_ino) of directories already entered

    def _dir_key(self, path: str) -> Optional[tuple]:
        try:
            st = os.stat(path)
        except OSError:
            return None
        return (st.st_dev, st.st_ino)

    def walk(self) -> Iterator[WalkEntry]:
        yield from self._walk_dir(self.root, "", self.exclude, depth=0)

    def _walk_dir(self, absdir: str, reldir: str, inherited_excludes: List[str], depth: int) -> Iterator[WalkEntry]:
        if self.stats.cap_hit:
            return
        if depth > self.max_depth:
            return
        # Every directory actually entered is tracked here - not just symlinked
        # ones - so a cycle closed by an ordinary (non-symlink) directory further
        # down a followed-symlink path is still caught (e.g. a/link -> b,
        # b/sub -> ... -> a would otherwise only have checked "b", not "a").
        key = self._dir_key(absdir)
        if key is not None:
            if key in self._visited_dirs:
                self.stats.dirs_skipped_loop += 1
                return
            self._visited_dirs.add(key)
        self.stats.dirs_visited += 1
        excludes = inherited_excludes
        if self.use_gitignore:
            gi = os.path.join(absdir, GITIGNORE_FILENAME)
            local = _load_gitignore(gi)
            if local:
                excludes = list(inherited_excludes) + local
        try:
            with os.scandir(absdir) as it:
                entries = list(it)
        except PermissionError:
            self.stats.files_skipped_error += 1
            return
        except OSError:
            self.stats.files_skipped_error += 1
            return

        for e in entries:
            if self.stats.cap_hit:
                return
            name = e.name
            rel = f"{reldir}/{name}" if reldir else name
            if name in self.exclude_dirs or _matches_any(name, rel, excludes):
                self.stats.files_skipped_excluded += 1
                continue
            try:
                is_symlink = e.is_symlink()
            except OSError:
                self.stats.files_skipped_error += 1
                continue

            if is_symlink:
                # Resolve through the link with a single guarded stat: this is what
                # raises on a broken target or a self-referential loop (`a -> a`),
                # so any failure here just means "can't read this one", not a crash.
                try:
                    st = os.stat(e.path, follow_symlinks=True)
                except OSError:
                    self.stats.files_skipped_error += 1
                    continue
                if stat.S_ISDIR(st.st_mode):
                    if not self.follow_symlinks:
                        self.stats.dirs_skipped_symlink += 1
                        continue
                    yield from self._walk_dir(e.path, rel, excludes, depth + 1)
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue  # symlink to a device/socket/fifo: never read
                # else: a symlink to a regular file - read it like any other file,
                # using the resolved (target) stat below.
            else:
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    self.stats.files_skipped_error += 1
                    continue
                if stat.S_ISDIR(st.st_mode):
                    yield from self._walk_dir(e.path, rel, excludes, depth + 1)
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue  # device files, sockets, FIFOs: never read

            self.stats.files_seen += 1
            if self.stats.files_seen > self.max_files:
                self.stats.cap_hit = True
                return
            if self.max_total_bytes and self.stats.bytes_seen + st.st_size > self.max_total_bytes:
                self.stats.cap_hit = True
                return
            self.stats.bytes_seen += st.st_size
            yield WalkEntry(abspath=e.path, relpath=rel, size=st.st_size, mtime=st.st_mtime, is_symlink=is_symlink)
