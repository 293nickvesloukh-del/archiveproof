from __future__ import annotations

import hashlib
import os
import sqlite3
import stat
import zipfile
import zlib
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Callable

CHUNK = 1024 * 1024
Progress = Callable[[str], None]
MEDIA = set("jpg jpeg png gif webp heic heif avif tiff tif bmp ico dng raw cr2 cr3 nef arw raf orf rw2 psd jxl mp4 mov m4v avi mkv mpg mpeg mts m2ts 3gp webm wmv flv ts vob mod mpeg4 ogv mxf asf rm rmvb".split())
META = {"json", "xmp", "aae"}


def kind(name: str) -> str:
    ext = PurePosixPath(name.replace("\\", "/")).suffix.lower().lstrip(".")
    return "metadata" if ext in META else "media" if ext in MEDIA else "other"


def hashes(stream, limit=None, cancel=lambda: False):
    a, b = hashlib.sha256(), hashlib.sha1(usedforsecurity=False)
    n = 0
    while True:
        if cancel():
            raise InterruptedError("Cancelled")
        block = stream.read(CHUNK)
        if not block:
            break
        n += len(block)
        if limit is not None and n > limit:
            raise ValueError("Read exceeds expected size")
        a.update(block)
        b.update(block)
    if limit is not None and n != limit:
        raise ValueError("Read size differs from expected size")
    return a.hexdigest(), b.hexdigest(), n


def fingerprint(st):
    """Compare snapshots from the same stat API; include descriptor change time."""
    return ":".join(str(x) for x in (st.st_dev, st.st_ino, st.st_mode, st.st_size,
                                     st.st_mtime_ns, st.st_ctime_ns))


def check_open_identity(path_stat, fd_stat, *, windows=None):
    """Check that the opened file is the same object observed at the path.

    Windows Python 3.12+ exposes birth time separately. Path stat can still
    report creation time in st_ctime_ns while fstat reports change time
    (CPython #157671). Compare equivalent fields across APIs, then compare
    complete snapshots within each API before/after reading.
    """
    if windows is None:
        windows = os.name == "nt"
    fields = ["st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns"]
    if windows and hasattr(path_stat, "st_birthtime_ns") and hasattr(fd_stat, "st_birthtime_ns"):
        fields.append("st_birthtime_ns")
    else:
        fields.append("st_ctime_ns")
    different = [name for name in fields if getattr(path_stat, name) != getattr(fd_stat, name)]
    if not stat.S_ISREG(fd_stat.st_mode):
        different.append("file type")
    if different:
        raise ValueError("File changed before reading (stat fields: " + ", ".join(different) + ")")


@dataclass
class Entry:
    origin: str
    name: str
    size: int = 0
    sha256: str = ""
    sha1: str = ""
    error: str = ""
    index: int | None = None

    @property
    def category(self):
        return kind(self.name)


@dataclass
class Scan:
    entries: list[Entry] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)


class Cache:
    """Optional fingerprint-based cache. Never authoritative over changed files."""
    def __init__(self, path=None):
        self.db = None
        if path is not None:
            p = Path(path)
            if p.is_symlink() or (p.exists() and not p.is_file()):
                raise ValueError("Cache must be a regular file")
            if not p.exists():
                fd = os.open(p, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                os.close(fd)
            self.db = sqlite3.connect(p)
            self.db.execute("CREATE TABLE IF NOT EXISTS hash_cache_v1 (k TEXT PRIMARY KEY, f TEXT NOT NULL, h256 TEXT NOT NULL, h1 TEXT NOT NULL, size INTEGER NOT NULL)")
            self.db.commit()

    def get(self, k, f):
        if self.db:
            row = self.db.execute("SELECT h256,h1,size FROM hash_cache_v1 WHERE k=? AND f=?", (k, f)).fetchone()
            if row:
                return row
        return None

    def put(self, k, f, value):
        if self.db:
            self.db.execute("INSERT OR REPLACE INTO hash_cache_v1 VALUES (?,?,?,?,?)", (k, f, *value))
            self.db.commit()

    def close(self):
        if self.db:
            self.db.close()


def scan_paths(paths, cache=None, progress: Progress = lambda _: None, cancel=lambda: False, allow_zip=True):
    scan = Scan()
    cache = cache or Cache()

    def read_file(p, base, rel):
        e = Entry(str(base), rel)
        try:
            if cancel():
                raise InterruptedError("Cancelled")
            before = p.lstat()
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("Not a regular file (links are not followed)")
            e.size = before.st_size
            path_before = fingerprint(before)
            k = str(p)
            # O_NOFOLLOW prevents a symlink substitution on platforms with the flag.
            # Always check the opened descriptor, even when reusing cached bytes.
            with os.fdopen(os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)), "rb") as stream:
                opened = os.fstat(stream.fileno())
                check_open_identity(before, opened)
                fd_before = fingerprint(opened)
                f = "fd-v2:" + fd_before
                value = cache.get(k, f)
                fresh = value is None
                if fresh:
                    value = hashes(stream, e.size, cancel)
                if fingerprint(os.fstat(stream.fileno())) != fd_before:
                    raise ValueError("File changed while reading")
                after = p.lstat()
                if fingerprint(after) != path_before:
                    raise ValueError("File changed during scan")
                check_open_identity(after, opened)
            if fresh:
                cache.put(k, f, value)
            e.sha256, e.sha1, _ = value
        except InterruptedError:
            raise
        except (OSError, ValueError) as exc:
            e.error = str(exc)
        scan.entries.append(e)
        progress(f"Scanned {len(scan.entries):,} entries")

    def read_zip(p):
        start = len(scan.entries)
        try:
            before = p.lstat()
            if not stat.S_ISREG(before.st_mode):
                raise ValueError("ZIP must be a regular file")
            f = fingerprint(before)
            with zipfile.ZipFile(p, "r") as z:
                for i, member in enumerate(z.infolist()):
                    if cancel():
                        raise InterruptedError("Cancelled")
                    if member.is_dir():
                        continue
                    e = Entry(str(p), member.filename, member.file_size, index=i)
                    try:
                        mode = member.external_attr >> 16
                        if stat.S_ISLNK(mode):
                            raise ValueError("ZIP symbolic link is not a regular file")
                        # Never extract any member. Even traversal names are only labels.
                        k = f"{p}::ZIP::{i}"
                        ef = f"{f}:{member.CRC}:{member.file_size}:{member.compress_size}:{member.header_offset}"
                        value = cache.get(k, ef)
                        if value is None:
                            with z.open(member) as stream:
                                value = hashes(stream, member.file_size, cancel)
                            cache.put(k, ef, value)
                        e.sha256, e.sha1, _ = value
                    except InterruptedError:
                        raise
                    except (OSError, ValueError, RuntimeError, EOFError, zipfile.BadZipFile, NotImplementedError, zlib.error) as exc:
                        e.error = str(exc)
                    scan.entries.append(e)
                    progress(f"Scanned {len(scan.entries):,} entries")
            if fingerprint(p.lstat()) != f:
                raise ValueError("ZIP changed during scan")
        except InterruptedError:
            raise
        except (OSError, ValueError, RuntimeError, EOFError, zipfile.BadZipFile, NotImplementedError, zlib.error) as exc:
            scan.errors.append(f"{p}: {exc}")
            for e in scan.entries[start:]:
                e.error = "Archive scan incomplete; cannot trust this entry"
                e.sha256 = e.sha1 = ""

    for raw in dict.fromkeys(map(str, paths)):
        if cancel():
            raise InterruptedError("Cancelled")
        p = Path(raw).absolute()
        if p.is_symlink():
            scan.errors.append(f"{p}: symbolic link skipped")
            continue
        if p.is_dir():
            def err(exc):
                scan.errors.append(str(exc))
            for root, dirs, names in os.walk(p, followlinks=False, onerror=err):
                dirs.sort()
                names.sort()
                for d in list(dirs):
                    target = Path(root) / d
                    if target.is_symlink():
                        dirs.remove(d)
                        scan.errors.append(f"{target}: directory symlink skipped")
                for name in names:
                    child = Path(root) / name
                    read_file(child, p, child.relative_to(p).as_posix())
        elif allow_zip and p.suffix.lower() == ".zip":
            read_zip(p)
        elif p.is_file() and not allow_zip:
            read_file(p, p.parent, p.name)
        else:
            scan.errors.append(f"{p}: expected directory or ZIP archive" if allow_zip else f"{p}: destination not found")
    return scan


def check_cache_location(cache_path, inputs):
    if cache_path is None:
        return
    p = Path(cache_path).resolve()
    for raw in inputs:
        root = Path(raw).resolve()
        if p == root or (root.is_dir() and p.is_relative_to(root)):
            raise ValueError("Cache must be outside source and destination")


def local_compare(source: Scan, dest: Scan):
    by_digest, by_name = defaultdict(list), defaultdict(list)
    for e in dest.entries:
        if not e.error and e.sha256:
            by_digest[e.sha256].append(e)
            by_name[PurePosixPath(e.name).name.casefold()].append(e)
    rows = []
    incomplete = bool(dest.errors or any(x.error for x in dest.entries))
    for e in source.entries:
        if e.error or not e.sha256:
            rows.append(row(e, "unknown", e.error or "No hash"))
        elif by_digest[e.sha256]:
            match = by_digest[e.sha256][0]
            rows.append(row(e, "verified", "SHA-256 identical", f"{match.origin} / {match.name}", len(by_digest[e.sha256])))
        elif by_name[PurePosixPath(e.name).name.casefold()]:
            rows.append(row(e, "different", "Same basename exists, but no exact matching digest found"))
        elif incomplete:
            rows.append(row(e, "unknown", "Destination scan incomplete"))
        else:
            rows.append(row(e, "not_found", "No exact matching bytes in scanned destination"))
    return rows


def row(e, status, detail, match="", copies=0):
    return {**asdict(e), "category": e.category, "status": status, "detail": detail, "match": match, "destination_copies": copies}


def report(source, rows, destination_errors, mode):
    counts = Counter(r["status"] for r in rows)
    unique = {r["sha256"] for r in rows if r["sha256"]}
    verified = {r["sha256"] for r in rows if r["status"] == "verified"}
    return {
        "schema": 1, "mode": mode, "counts": dict(counts),
        "entries": len(rows), "unique_readable_content": len(unique),
        "duplicate_source_entries": sum(bool(r["sha256"]) for r in rows) - len(unique),
        "verified_unique_content": len(verified),
        "source_errors": source.errors, "destination_errors": destination_errors,
        "rows": rows,
        "warning": "Only the selected readable inputs were checked. No guarantee of complete Takeout export, album/date metadata, physical durability or safe deletion. Keep independent backups."
    }
