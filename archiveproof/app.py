import os
from pathlib import Path

from .core import Cache, check_cache_location, local_compare, report, scan_paths
from .immich import Immich, compare
from .reporting import save


def audit(sources, output, destination=None, server=None, key=None, mode="verify", allow_http=False,
          cache_path=None, progress=lambda _: None, cancel=lambda: False):
    if not sources or bool(destination) == bool(server):
        raise ValueError("Select source archives/folders and exactly one destination")
    inputs = [Path(p).resolve() for p in sources]
    if destination:
        d = Path(destination).resolve()
        if not d.is_dir():
            raise ValueError("Destination must be an existing directory")
        for p in inputs:
            if p == d or p.is_relative_to(d) or d.is_relative_to(p):
                raise ValueError("Source and destination must not overlap")
        inputs.append(d)
    if Path(output).exists():
        raise ValueError("Output directory already exists; choose a new directory")
    check_cache_location(output, inputs)
    check_cache_location(cache_path, inputs)
    if cache_path and Path(cache_path).resolve() == Path(output).resolve():
        raise ValueError("Cache and report must be different paths")
    if mode not in {"verify", "index", "deep"}:
        raise ValueError("Invalid Immich mode")
    cache = Cache(cache_path)
    try:
        src = scan_paths(sources, cache=cache, progress=progress, cancel=cancel)
        if not src.entries:
            src.errors.append("No entries were found in the selected source")
        if destination:
            # Always freshly read destination (even when source resume cache is enabled).
            dst = scan_paths([destination], progress=progress, cancel=cancel, allow_zip=False)
            rows = local_compare(src, dst)
            result = report(src, rows, dst.errors + [f"{e.origin}/{e.name}: {e.error}" for e in dst.entries if e.error], "local SHA-256")
        else:
            rows, errors = compare(src, Immich(server, key, allow_http), mode, progress, cancel)
            result = report(src, rows, errors, "Immich " + mode)
        if cancel():
            raise InterruptedError("Cancelled")
        path = save(result, output)
        return result, path
    finally:
        cache.close()
