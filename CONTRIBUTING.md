# Contributing to ArchiveProof

Please use synthetic or explicitly anonymized data in issues and pull requests. Never post real API keys, personal filenames, photos, GPS data or private server addresses. Describe server version and relevant permission settings, expected and actual result.

Priorities:
- real Immich integration coverage across supported versions, especially external libraries and hidden/archived assets;
- safe sidecar matching and album/capture-time auditing with separate evidence;
- reporting performance and incremental verification for large archives;
- cross-platform packaging and accessibility.

Run `python -m unittest discover -s tests -v`. The app must remain read-only toward inputs/servers. New integrations must distinguish an index assertion from byte verification; do not make automated deletion decisions. Keep changes focused and add regression tests.
