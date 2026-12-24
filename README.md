# ArchiveProof

**Did all of your original photos and videos actually survive the migration?**

ArchiveProof is an independent, read-only migration auditor for Google Photos Takeout ZIPs, extracted folders, local/NAS archives and Immich. It checks bytes, not just filenames or file counts. It never uploads, moves, edits or deletes originals.

[Example audit report (HTML)](docs/demo.html) — generated from synthetic inputs.

## What it checks

- Add multiple Takeout ZIP parts or extracted folders. ZIP members are streamed directly, including uncommon file extensions, without extracting a second archive.
- Local/NAS targets are freshly hashed with SHA-256. Renamed files and identical duplicates are recognized; distinct same-name files are not treated as identical.
- Immich targets use the authenticated user's visible, owned, non-trashed, online inventory. In **verify** mode, matching SHA-1 index candidates are streamed from the original-file endpoint for independent SHA-256 verification. **Deep** mode reads all accessible owned originals, including ones whose index hashes may not match the source (large network transfer). **Index** mode is a fast preliminary scan; it never labels index-only results as byte-verified.
- Per-entry evidence, including source archive and member index, duplicates, unknown file types, unreadable files and scan errors. Reports are offline HTML with interactive filters, JSON, and spreadsheet-safe CSV.
- Optional fingerprint-based SQLite cache resumes hashing completed source files across runs. Destination originals are always freshly checked.

## Quick start

Python 3.10+; no third-party runtime packages. Windows/macOS/Linux. Tkinter is needed only for the GUI (on some Linux distributions install the distribution's Python Tk package).

Download or clone this repository, then from its directory:

```sh
python -m archiveproof --gui
```

On Windows, run `start.bat`. To install the CLI into a Python environment, `python -m pip install .`.

### Local or NAS destination

```sh
python -m archiveproof --source takeout-001.zip --source takeout-002.zip --destination /mnt/photos --output ./audit-2026
```

Mount your NAS as a normal filesystem first. Select *all* ZIP parts explicitly. For an extracted folder, use it as a source instead. The report directory must be new, outside all scanned folders. Add `--cache ./source-cache.sqlite` to reuse unchanged source hashes. Omit the cache for a fresh read of every original.

### Immich destination (experimental integration)

Create an API key in **your own Immich server**, with **user.read**, **asset.read**, and, for verify/deep, **asset.download**. Do not select write or delete permissions. The CLI asks for the key without echoing it (or uses the `IMMICH_API_KEY` environment variable). GUI fields are masked, not persisted.

```sh
python -m archiveproof --source takeout-001.zip --immich https://photos.example.local --mode verify --output ./audit-immich
```

Use a trusted HTTPS endpoint. HTTP is blocked unless explicitly enabled via `--allow-http` for a trusted LAN; this transmits the key without TLS. No redirects, external URL following, implicit proxies, or telemetry. The app does not send local paths, hashes or source data to Immich. It retrieves your user ID and paginated metadata and optionally downloads originals for hashing.

The adapter targets Immich's v2-compatible metadata paging and original endpoints; the contract was reviewed against the upstream source. Integration tests use an HTTP fixture, not a deployed Immich instance. Different server versions/permissions may result in an incomplete report. See the upstream [metadata search controller](https://github.com/immich-app/immich/blob/main/server/src/controllers/search.controller.ts), [current user controller](https://github.com/immich-app/immich/blob/main/server/src/controllers/user.controller.ts) and [original asset controller](https://github.com/immich-app/immich/blob/main/server/src/controllers/asset-media.controller.ts).

### Interpret the report

| Status | Meaning |
|---|---|
| Verified bytes | A scanned destination original had identical SHA-256. |
| Different | Same basename or indexed candidate exists, but no verified exact match; not proof of corruption, because the name can be reused. |
| Not found | No exact match within the checked scope, not necessarily absent everywhere. |
| Unknown | Read, inventory or download failed, or evidence was incomplete. |
| Index match only | Immich reports an SHA-1 match; original bytes have not been verified. |
| Metadata not checked | Sidecar is tracked but album, timestamp, GPS, faces and other metadata migration is not verified on Immich. |

Duplicates in the source are counted separately from unique content: two identical source entries can legitimately match one destination file. Local metadata sidecars are checked byte-for-byte; on Immich, JSON/XMP/AAE sidecars are explicitly **not verified**. Other extensions are not silently dropped.

CLI exit codes: 0 = at least one entry, every entry byte-verified, no scan errors; 2 = report contains exceptions/unverified entries; 1 = audit could not complete; 130 = cancelled.

## Safety and scope

This project does **not** determine whether it is safe to delete your originals. Matching bytes at the time of a read are not a guarantee of complete Google exports, preserved albums or timestamps, future durability, or independent physical backups. Never delete originals solely on the basis of this report; keep a second independently verified copy.

The caller supplies all ZIP parts; the program cannot know whether Google failed to export something. Converted/re-encoded media or intentionally changed embedded EXIF will not match byte-for-byte. The fast Immich modes may miss external libraries with path-based hashes, locked or hidden items, or unlisted assets; deep mode can only check accessible originals. Stop active imports or library changes while auditing. Symlinks are skipped/reported; nested archives and .tgz are not unpacked. Large libraries need time and memory for the indexed file list; report size scales with entry count.

The optional local cache trusts filesystem identity, size and high-resolution modification/change times. It is not a cryptographic proof that a cached source stayed unchanged. Run a fresh audit before consequential decisions. Files are read in 1 MiB chunks; ZIP members are never extracted. ZIP CRC errors and inaccessible entries are reported. Do not process untrusted archives without normal safeguards against resource exhaustion.

Reports/cache contain paths, hashes and filenames; protect them as private data. No secrets are stored by ArchiveProof. The software does not change originals, but may read them over the network and create local output/cache files.

## Development

```sh
python -m unittest discover -s tests -v
```

Run the same suite on major platforms via GitHub Actions. To generate a synthetic demo report, run `python demo.py ./demo-output` in a new directory. No personal media needed.

Contributions: reproducible bug reports, real anonymized edge cases, version-specific Immich test results, metadata/date/album audit and more providers are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

[Русская документация](README.ru.md) · MIT License · Not affiliated with Google or Immich.
