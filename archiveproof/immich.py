"""Read-only Immich adapter. No upload, update, delete or redirect operations."""
from __future__ import annotations

import base64
import hashlib
import http.client
import json
import re
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import defaultdict
from pathlib import PurePosixPath

from .core import CHUNK, row


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def normalize_sha1(value):
    if not isinstance(value, str):
        raise ValueError("Missing server checksum")
    if re.fullmatch(r"[a-fA-F0-9]{40}", value):
        return value.lower()
    raw = base64.b64decode(value, validate=True)
    if len(raw) != 20:
        raise ValueError("Invalid server checksum")
    return raw.hex()


class Immich:
    def __init__(self, base, key, allow_http=False, timeout=60):
        p = urllib.parse.urlsplit(base.strip())
        if (p.scheme not in {"https", "http"} or not p.hostname or p.username or p.password or p.query or p.fragment):
            raise ValueError("Enter an Immich HTTP(S) URL without credentials, query or fragment")
        if p.scheme == "http" and not allow_http:
            raise ValueError("HTTP exposes API keys; explicitly allow only on a trusted network")
        if not key or "\n" in key or "\r" in key:
            raise ValueError("Enter an Immich API key")
        base = base.strip().rstrip("/")
        self.base = base if base.endswith("/api") else base + "/api"
        self.key = key
        self.timeout = timeout
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def request(self, path, body=None):
        # Paths are fixed code routes or validated UUIDs. No server-provided URL is followed.
        data = None if body is None else json.dumps(body).encode()
        headers = {"x-api-key": self.key, "Accept-Encoding": "identity"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.base + path, data=data, headers=headers)
        return self.opener.open(req, timeout=self.timeout)

    def json(self, path, body=None):
        with self.request(path, body) as response:
            if response.status != 200:
                raise ValueError(f"Unexpected HTTP status {response.status}")
            content = response.read(32 * 1024 * 1024 + 1)
            if len(content) > 32 * 1024 * 1024:
                raise ValueError("API response too large")
            return json.loads(content)

    def inventory(self, progress, cancel):
        owner = str(uuid.UUID(self.json("/users/me")["id"]))
        found, seen, errors = [], set(), []
        page = 1
        while True:
            if cancel():
                raise InterruptedError("Cancelled")
            try:
                payload = self.json("/search/metadata", {"page": page, "size": 500})
                assets = payload["assets"]
                items = assets["items"]
                if not isinstance(items, list):
                    raise ValueError("Invalid inventory page")
                for a in items:
                    aid = str(uuid.UUID(a["id"]))
                    if aid in seen:
                        raise ValueError("Repeated asset ID; library may have changed during pagination")
                    seen.add(aid)
                    if "ownerId" not in a:
                        raise ValueError("Inventory omitted asset owner")
                    if a["ownerId"] != owner:
                        continue
                    if a.get("isTrashed") is not False or a.get("isOffline") is not False:
                        continue
                    try:
                        sha1 = normalize_sha1(a.get("checksum"))
                    except (ValueError, TypeError):
                        sha1 = ""
                        errors.append(f"{aid}: unavailable or invalid indexed checksum")
                    name = a.get("originalFileName")
                    found.append((aid, sha1, name if isinstance(name, str) else aid))
                progress(f"Immich inventory: {len(found):,} owned, available assets")
                if "nextPage" not in assets:
                    raise ValueError("Unsupported pagination schema")
                nxt = assets["nextPage"]
                if nxt is None:
                    break
                if int(nxt) != page + 1 or not items or page >= 1_000_000:
                    raise ValueError("Invalid pagination")
                page += 1
            except InterruptedError:
                raise
            except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException) as exc:
                errors.append(f"Inventory incomplete: {type(exc).__name__}: {exc}")
                break
        return found, errors

    def original(self, aid, max_bytes, cancel):
        aid = str(uuid.UUID(aid))
        h = hashlib.sha256()
        n = 0
        with self.request(f"/assets/{aid}/original") as response:
            if response.status != 200:
                raise ValueError("Expected complete original, not partial content")
            length = response.headers.get("Content-Length")
            if length is not None and int(length) > max_bytes:
                return None  # Larger than every selected source: cannot be identical.
            while True:
                if cancel():
                    raise InterruptedError("Cancelled")
                block = response.read(CHUNK)
                if not block:
                    break
                n += len(block)
                if n > max_bytes:
                    return None
                h.update(block)
            if length is not None and n != int(length):
                raise ValueError("Incomplete original download")
        return h.hexdigest(), n


def compare(source, client, mode="verify", progress=lambda _: None, cancel=lambda: False):
    # Only metadata comes from server; never send local paths, file bytes or hashes.
    assets, errors = client.inventory(progress, cancel)
    by_sha1, by_name, by_bytes = defaultdict(list), defaultdict(list), defaultdict(list)
    for aid, sha1, name in assets:
        if sha1:
            by_sha1[sha1].append((aid, name))
        by_name[PurePosixPath(name).name.casefold()].append(aid)
    checking = [e for e in source.entries if e.sha256 and not e.error and e.category != "metadata"]
    source_sha = {e.sha1 for e in checking}
    max_size = max((e.size for e in checking), default=0)
    outcomes = {}
    if mode != "index":
        todo = [(aid, sha1, name) for aid, sha1, name in assets if mode == "deep" or sha1 in source_sha]
        for i, (aid, sha1, name) in enumerate(todo, 1):
            if cancel():
                raise InterruptedError("Cancelled")
            try:
                checked = client.original(aid, max_size, cancel)
                outcomes[aid] = "different"
                if checked:
                    digest, _ = checked
                    by_bytes[digest].append((aid, name))
                    outcomes[aid] = "read"
            except InterruptedError:
                raise
            except (OSError, ValueError, RuntimeError, http.client.HTTPException) as exc:
                outcomes[aid] = "unknown"
                errors.append(f"{aid}: original unavailable ({type(exc).__name__})")
            progress(f"Verified server originals {i:,}/{len(todo):,}")
    rows = []
    for e in source.entries:
        candidates = by_sha1.get(e.sha1, [])
        if e.error or not e.sha256:
            rows.append(row(e, "unknown", e.error or "No hash"))
        elif e.category == "metadata":
            rows.append(row(e, "metadata_unchecked", "Takeout sidecar retained in report; server album/date metadata not audited"))
        elif by_bytes[e.sha256]:
            aid, name = by_bytes[e.sha256][0]
            rows.append(row(e, "verified", "Downloaded original SHA-256 identical", f"{aid} / {name}", len(by_bytes[e.sha256])))
        elif mode == "index" and candidates:
            aid, name = candidates[0]
            rows.append(row(e, "indexed_only", "Server reports matching SHA-1; bytes not downloaded", f"{aid} / {name}", len(candidates)))
        elif candidates:
            if any(outcomes.get(aid) == "unknown" for aid, _ in candidates):
                rows.append(row(e, "unknown", "Matching index entry exists, but original could not be read"))
            else:
                rows.append(row(e, "different", "Indexed SHA-1 matched, downloaded original did not match SHA-256"))
        elif errors:
            rows.append(row(e, "unknown", "Server inventory or download incomplete"))
        elif by_name[PurePosixPath(e.name).name.casefold()]:
            rows.append(row(e, "different" if mode == "deep" else "not_found", "Same basename exists; no exact checked match"))
        else:
            rows.append(row(e, "not_found", "No exact match in checked server inventory; hidden assets or path-based hashes may be missed"))
    return rows, errors
