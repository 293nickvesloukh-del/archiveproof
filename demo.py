"""Generate a reproducible synthetic demo, never using real photos."""
import tempfile
import zipfile
import sys
from pathlib import Path
from archiveproof.core import scan_paths, local_compare, report
from archiveproof.reporting import save

def main(output):
    with tempfile.TemporaryDirectory() as t:
        p = Path(t)
        z1 = p / "takeout-001.zip"
        z2 = p / "takeout-002.zip"
        d = p / "NAS"
        d.mkdir()
        one = {
            "Google Photos/2024/Alps.jpg": b"synthetic-photo-original-1",
            "Google Photos/2024/Alps.jpg.json": b'{"title":"Alps.jpg"}',
            "Google Photos/2024/Family.mp4": b"synthetic-video-original-2",
            "Google Photos/2024/Old-camera.MOD": b"synthetic-camera-video-3",
        }
        two = {
            "Google Photos/Favorites/Alps.jpg": one["Google Photos/2024/Alps.jpg"],
            "Google Photos/2025/Beach.heic": b"synthetic-photo-original-4",
            "Google Photos/2025/Concert.mov": b"synthetic-video-original-5",
            "Google Photos/2025/Portrait.png": b"synthetic-photo-original-6",
        }
        for z, data in [(z1, one), (z2, two)]:
            with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as f:
                for name, value in data.items():
                    f.writestr(name, value)
        (d/"Renamed-Alps.jpg").write_bytes(one["Google Photos/2024/Alps.jpg"])
        (d/"Alps.jpg.json").write_bytes(one["Google Photos/2024/Alps.jpg.json"])
        (d/"Family.mp4").write_bytes(one["Google Photos/2024/Family.mp4"])
        (d/"Beach.heic").write_bytes(b"synthetic-changed-content")
        (d/"Portrait.png").write_bytes(two["Google Photos/2025/Portrait.png"])
        src=scan_paths([z1,z2])
        dst=scan_paths([d],allow_zip=False)
        # Keep the published demo free of machine-specific filesystem paths.
        for e in src.entries+dst.entries:
            e.origin=Path(e.origin).name
        r=report(src,local_compare(src,dst),dst.errors,"synthetic local demo")
        print(r["counts"])
        print(save(r,output))

if __name__=="__main__":
    main(sys.argv[1] if len(sys.argv)>1 else "./demo-output")
