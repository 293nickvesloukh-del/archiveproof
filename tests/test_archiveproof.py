import base64
import csv
import hashlib
import json
import os
import stat
from types import SimpleNamespace
import subprocess
import sys
import tempfile
import threading
import unittest
import uuid
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from archiveproof.app import audit
from archiveproof.core import Cache, Entry, Scan, check_cache_location, check_open_identity, hashes, local_compare, scan_paths
from archiveproof.immich import Immich, compare, normalize_sha1
from archiveproof.reporting import html_report, safe_csv

OWNER = str(uuid.uuid4())
ID = str(uuid.uuid4())
OTHER = str(uuid.uuid4())
DATA = b"original content"
SHA1 = hashlib.sha1(DATA).hexdigest()
SHA256 = hashlib.sha256(DATA).hexdigest()

def entry(data=DATA, name="photo.jpg"):
    return Entry("test", name, len(data), hashlib.sha256(data).hexdigest(), hashlib.sha1(data).hexdigest())


class Files(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.src = self.root / "source"
        self.dst = self.root / "dest"
        self.src.mkdir()
        self.dst.mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def test_exact_renamed(self):
        (self.src / "photo.jpg").write_bytes(DATA)
        (self.dst / "renamed.jpg").write_bytes(DATA)
        result, path = audit([self.src], self.root / "report", destination=self.dst)
        self.assertEqual(result["counts"], {"verified": 1})
        self.assertTrue(path.is_file())
        self.assertEqual(json.loads(path.with_suffix(".json").read_text())["entries"], 1)

    def test_duplicates_and_parts(self):
        zips=[]
        for i in range(2):
            z = self.root / f"part{i}.zip"
            zips.append(z)
            with zipfile.ZipFile(z, "w", compression=zipfile.ZIP_DEFLATED) as f:
                f.writestr(f"Takeout/Google Photos/album{i}/photo.jpg", DATA)
        (self.dst / "renamed.jpg").write_bytes(DATA)
        result,_ = audit(zips,self.root/"result",destination=self.dst)
        self.assertEqual(result["counts"], {"verified":2}, result)
        self.assertEqual(result["duplicate_source_entries"], 1)
        self.assertEqual(result["verified_unique_content"], 1)
        self.assertEqual(list(self.root.glob("Takeout")), [])

    def test_different_name_and_missing_unknown_extensions(self):
        (self.src / "photo.jpg").write_bytes(DATA)
        (self.src / "video.unknown").write_bytes(b"unknown")
        (self.dst / "photo.jpg").write_bytes(b"changed")
        r,_ = audit([self.src], self.root/"r",destination=self.dst)
        self.assertEqual(r["counts"], {"different": 1, "not_found": 1}, r)
        self.assertEqual(next(x for x in r["rows"] if x["name"]=="video.unknown")["category"],"other")

    def test_metadata_in_local_comparison(self):
        (self.src/"photo.jpg.json").write_text('{"title":"photo.jpg"}')
        (self.dst/"photo.jpg.json").write_text('{"title":"photo.jpg"}')
        r,_ = audit([self.src],self.root/"r", destination=self.dst)
        self.assertEqual(r["rows"][0]["category"],"metadata")
        self.assertEqual(r["rows"][0]["status"],"verified")

    def test_corrupt_zip(self):
        z=self.root/"bad.zip"
        z.write_bytes(b"not zip")
        r,_=audit([z],self.root/"r",destination=self.dst)
        self.assertTrue(r["source_errors"])
        self.assertEqual(r["entries"],0)

    def test_corrupt_zip_member_crc(self):
        z=self.root/"broken.zip"
        with zipfile.ZipFile(z,"w",compression=zipfile.ZIP_STORED) as f:
            f.writestr("a.jpg",DATA)
        z.write_bytes(z.read_bytes().replace(DATA,b"X"*len(DATA),1))
        s=scan_paths([z])
        self.assertTrue(s.entries[0].error)
        self.assertEqual(s.entries[0].sha256,"")

    def test_traversal_is_only_label(self):
        z=self.root/"part.zip"
        with zipfile.ZipFile(z,"w") as f:
            f.writestr("../escaped.jpg", DATA)
        s=scan_paths([z])
        self.assertEqual(s.entries[0].sha256,SHA256)
        self.assertFalse((self.root/"escaped.jpg").exists())

    def test_zip_duplicate_member_names(self):
        import warnings
        z=self.root/"part.zip"
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            with zipfile.ZipFile(z,"w") as f:
                f.writestr("same.jpg", DATA)
                f.writestr("same.jpg", b"second")
        s=scan_paths([z])
        self.assertEqual(len(s.entries),2)
        self.assertNotEqual(s.entries[0].sha256,s.entries[1].sha256)

    def test_windows_stat_ctime_uses_compatible_fields(self):
        path = SimpleNamespace(st_dev=1, st_ino=2, st_mode=stat.S_IFREG | 0o666,
                               st_size=15, st_mtime_ns=20, st_ctime_ns=10, st_birthtime_ns=10)
        fd = SimpleNamespace(**vars(path))
        fd.st_ctime_ns = 21
        check_open_identity(path, fd, windows=True)
        with self.assertRaisesRegex(ValueError, "st_ctime_ns"):
            check_open_identity(path, fd, windows=False)
        for field in ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_birthtime_ns", "st_mode"):
            changed = SimpleNamespace(**vars(fd))
            setattr(changed, field, getattr(changed, field) + 1)
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, field):
                check_open_identity(path, changed, windows=True)

    @unittest.skipUnless(os.name == "nt", "Windows stat diagnostic")
    def test_windows_rewritten_file(self):
        import time
        p = self.src / "rewritten.jpg"
        p.write_bytes(b"before")
        time.sleep(0.1)
        p.write_bytes(DATA)
        before = p.lstat()
        with p.open("rb") as stream:
            opened = os.fstat(stream.fileno())
            fields = ("st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns",
                      "st_ctime_ns", "st_birthtime_ns")
            print("Windows path/fd stat differences:",
                  [name for name in fields
                   if getattr(before, name, None) != getattr(opened, name, None)])
            check_open_identity(before, opened)
        result = scan_paths([self.src]).entries[0]
        self.assertEqual(result.sha256, SHA256, result.error)

    def test_descriptor_change_fails_closed_even_when_cached(self):
        p = self.src / "a.jpg"
        p.write_bytes(DATA)
        c = Cache(self.root / "cache.sqlite")
        try:
            self.assertEqual(scan_paths([self.src], c).entries[0].sha256, SHA256)
            real_fstat = os.fstat
            calls = 0

            def changed_after(fd):
                nonlocal calls
                s = real_fstat(fd)
                calls += 1
                if calls > 1:
                    fields = {k: getattr(s, k) for k in (
                        "st_dev", "st_ino", "st_mode", "st_size", "st_mtime_ns", "st_ctime_ns")}
                    if hasattr(s, "st_birthtime_ns"):
                        fields["st_birthtime_ns"] = s.st_birthtime_ns
                    fields["st_ctime_ns"] += 1
                    return SimpleNamespace(**fields)
                return s

            with patch("archiveproof.core.os.fstat", side_effect=changed_after):
                e = scan_paths([self.src], c).entries[0]
                self.assertIn("changed while reading", e.error)
                self.assertFalse(e.sha256)
        finally:
            c.close()

    def test_cache_invalidates_changed_file(self):
        p=self.src/"a.jpg"
        p.write_bytes(DATA)
        c=Cache(self.root/"cache.sqlite")
        try:
            a=scan_paths([self.src],c).entries[0]
            p.write_bytes(b"X"*len(DATA))
            b=scan_paths([self.src],c).entries[0]
            self.assertNotEqual(a.sha256,b.sha256)
        finally:
            c.close()

    def test_cache_reuses_unchanged(self):
        (self.src/"a.jpg").write_bytes(DATA)
        c=Cache(self.root/"cache.sqlite")
        try:
            scan_paths([self.src],c)
            with patch("archiveproof.core.hashes",side_effect=AssertionError("cache missed")):
                self.assertEqual(scan_paths([self.src],c).entries[0].sha256,SHA256)
        finally:
            c.close()

    def test_cache_inside_source_rejected(self):
        with self.assertRaises(ValueError):
            audit([self.src],self.root/"r",destination=self.dst,cache_path=self.src/"cache")

    def test_overlap_rejected(self):
        with self.assertRaises(ValueError):
            audit([self.src],self.root/"r",destination=self.src)

    def test_no_overwrite(self):
        out=self.root/"r"
        out.mkdir()
        with self.assertRaises(ValueError):
            audit([self.src],out,destination=self.dst)

    def test_no_symlink_traversal(self):
        try:
            (self.src/"link.jpg").symlink_to(self.dst/"target.jpg")
        except OSError:
            self.skipTest("Symlink unavailable")
        (self.dst/"target.jpg").write_bytes(DATA)
        s=scan_paths([self.src])
        self.assertTrue(s.entries[0].error)
        self.assertFalse(s.entries[0].sha256)

    def test_incomplete_destination_unknown(self):
        s=Scan([entry()])
        d=Scan([],["permission denied"])
        self.assertEqual(local_compare(s,d)[0]["status"],"unknown")

    def test_cancel_no_report(self):
        (self.src/"a.jpg").write_bytes(DATA)
        out=self.root/"r"
        with self.assertRaises(InterruptedError):
            audit([self.src],out,destination=self.dst,cancel=lambda:True)
        self.assertFalse(out.exists())

    def test_report_escapes_injection(self):
        (self.src/"=formula.jpg").write_bytes(DATA)
        r,p=audit([self.src],self.root/"r",destination=self.dst)
        r["rows"][0]["name"]="<script>alert(1)</script>"
        self.assertNotIn("<script>alert(1)</script>",html_report(r))
        self.assertEqual(safe_csv("=formula"),"'=formula")
        self.assertEqual(safe_csv("  +formula"),"'  +formula")

    def test_cli_exit_status(self):
        (self.src/"a.jpg").write_bytes(DATA)
        cmd=[sys.executable,"-m","archiveproof","--source",str(self.src),"--destination",str(self.dst),"--output",str(self.root/"r")]
        p=subprocess.run(cmd,capture_output=True,text=True)
        self.assertEqual(p.returncode,2,p.stderr)
        self.assertTrue((self.root/"r"/"report.html").exists())


def asset(aid=ID, owner=OWNER, data=DATA, **kw):
    d=dict(id=aid,ownerId=owner,isTrashed=False,isOffline=False,originalFileName="photo.jpg",checksum=base64.b64encode(hashlib.sha1(data).digest()).decode())
    d.update(kw)
    return d


class MockServer:
    def __init__(self, pages=None, original=DATA, redirect=False):
        self.pages=pages or [[asset()]]
        self.original=original
        self.redirect=redirect
        self.requests=[]
        outer=self
        class H(BaseHTTPRequestHandler):
            def log_message(self,*a): pass
            def handle_request(self):
                body=self.rfile.read(int(self.headers.get("Content-Length",0)))
                outer.requests.append((self.command,self.path,body,self.headers.get("x-api-key")))
                if self.headers.get("x-api-key")!="test-key":
                    self.send_error(403)
                    return
                if self.path=="/api/users/me":
                    data=json.dumps({"id":OWNER}).encode()
                elif self.path=="/api/search/metadata":
                    page=json.loads(body)["page"]
                    data=json.dumps({"assets":{"items":outer.pages[page-1],"nextPage":str(page+1) if page<len(outer.pages) else None}}).encode()
                elif self.path==f"/api/assets/{ID}/original":
                    if outer.redirect:
                        self.send_response(302)
                        self.send_header("Location","/leak")
                        self.end_headers()
                        return
                    if outer.original is None:
                        self.send_error(404)
                        return
                    data=outer.original
                else:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Length",str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            do_GET=do_POST=handle_request
        self.server=ThreadingHTTPServer(("127.0.0.1",0),H)
        self.thread=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.thread.start()
    def client(self):
        return Immich(f"http://127.0.0.1:{self.server.server_port}","test-key",allow_http=True)
    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


class Server(unittest.TestCase):
    def serve(self, **kw):
        s=MockServer(**kw)
        self.addCleanup(s.close)
        return s

    def test_server_bytes_verified(self):
        s=self.serve()
        rows,errors=compare(Scan([entry()]),s.client())
        self.assertEqual(rows[0]["status"],"verified")
        self.assertFalse(errors)
        self.assertEqual([x[1] for x in s.requests],["/api/users/me","/api/search/metadata",f"/api/assets/{ID}/original"])
        self.assertNotIn(SHA1.encode(),s.requests[1][2])
        self.assertNotIn(b"photo.jpg",s.requests[1][2])

    def test_index_only_not_verified(self):
        s=self.serve()
        rows,_=compare(Scan([entry()]),s.client(),mode="index")
        self.assertEqual(rows[0]["status"],"indexed_only")
        self.assertEqual(len(s.requests),2)

    def test_index_does_not_prove_bytes(self):
        s=self.serve(original=b"evil")
        rows,_=compare(Scan([entry()]),s.client())
        self.assertEqual(rows[0]["status"],"different")

    def test_original_missing_unknown(self):
        s=self.serve(original=None)
        r,errors=compare(Scan([entry()]),s.client())
        self.assertEqual(r[0]["status"],"unknown")
        self.assertTrue(errors)

    def test_owner_trash_offline_excluded(self):
        s=self.serve(pages=[[asset(owner=OTHER),asset(aid=OTHER,isTrashed=True)]])
        r,_=compare(Scan([entry()]),s.client())
        self.assertEqual(r[0]["status"],"not_found")
        self.assertEqual(len(s.requests),2)

    def test_pagination(self):
        s=self.serve(pages=[[asset(aid=OTHER,owner=OTHER)],[asset()]])
        r,_=compare(Scan([entry()]),s.client())
        self.assertEqual(r[0]["status"],"verified")
        self.assertEqual(len(s.requests),4)

    def test_repeated_page_incomplete(self):
        s=self.serve(pages=[[asset(aid=OTHER)],[asset(aid=OTHER)]])
        r,errors=compare(Scan([entry(b"not found")]),s.client(),mode="index")
        self.assertTrue(errors)
        self.assertEqual(r[0]["status"],"unknown")

    def test_deep_finds_path_based_hash(self):
        s=self.serve(pages=[[asset(data=b"fake path hash")]])
        row,_=compare(Scan([entry()]),s.client(),mode="deep")
        self.assertEqual(row[0]["status"],"verified")

    def test_no_redirect_key_leak(self):
        s=self.serve(redirect=True)
        r,_=compare(Scan([entry()]),s.client())
        self.assertEqual(r[0]["status"],"unknown")
        self.assertFalse(any(x[1]=="/leak" for x in s.requests))

    def test_metadata_is_explicitly_unchecked(self):
        s=self.serve()
        rows,_=compare(Scan([entry(name="photo.jpg.json")]),s.client())
        self.assertEqual(rows[0]["status"],"metadata_unchecked")
        self.assertEqual(len(s.requests),2)

    def test_http_opt_in(self):
        with self.assertRaises(ValueError):
            Immich("http://127.0.0.1:2283","test-key")

    def test_bad_urls(self):
        for url in ["file:///etc/passwd","https://user:pass@server","https://server?q=x"]:
            with self.assertRaises(ValueError):
                Immich(url,"test-key")

    def test_sha_normalization(self):
        self.assertEqual(normalize_sha1(SHA1),SHA1)
        self.assertEqual(normalize_sha1(base64.b64encode(bytes.fromhex(SHA1)).decode()),SHA1)
        with self.assertRaises(ValueError):
            normalize_sha1("garbage")


if __name__=="__main__":
    unittest.main()
