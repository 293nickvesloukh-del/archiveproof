import argparse
import getpass
import os
import sys
from . import __version__
from .app import audit

def main(argv=None):
    parser = argparse.ArgumentParser(description="ArchiveProof — read-only migration verification")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--gui", action="store_true", help="Launch the desktop application")
    parser.add_argument("--source", action="append", help="ZIP archive or extracted folder; repeat to add parts")
    g = parser.add_mutually_exclusive_group()
    g.add_argument("--destination", help="Local/NAS folder")
    g.add_argument("--immich", help="Immich server base URL")
    parser.add_argument("--mode", choices=["verify","index","deep"], default="verify", help="Immich: verify matching originals, index only, or all accessible originals")
    parser.add_argument("--allow-http", action="store_true", help="Explicitly allow plaintext API key on a trusted LAN")
    parser.add_argument("--cache", help="Optional source hash SQLite cache outside input paths")
    parser.add_argument("--output", help="New report directory outside input paths")
    args = parser.parse_args(argv)
    if args.gui:
        from .gui import launch
        launch()
        return 0
    if not args.source or not args.output or not (args.destination or args.immich):
        parser.error("--source, --output and either --destination or --immich are required")
    key = None
    if args.immich:
        key = os.environ.get("IMMICH_API_KEY") or getpass.getpass("Immich API key: ")
    try:
        result, path = audit(args.source, args.output, args.destination, args.immich, key,
                             args.mode, args.allow_http, args.cache, lambda msg: print("\r" + msg, end="", file=sys.stderr, flush=True))
        print(file=sys.stderr)
        print(f"Entries: {result['entries']} | {result['counts']}\nReport: {path}")
        return 0 if result["entries"] and result["counts"].get("verified", 0) == result["entries"] and not result["source_errors"] and not result["destination_errors"] else 2
    except (KeyboardInterrupt, InterruptedError):
        print("\nCancelled. No complete report was produced.", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"\nAudit failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
