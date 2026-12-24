"""Portable report formats, with all untrusted names escaped for HTML and CSV."""
import csv
import html
import json
from pathlib import Path

LABELS = {
    "verified": "Verified bytes", "different": "Different / possible change",
    "not_found": "Not found in checked scope", "unknown": "Could not verify",
    "indexed_only": "Index match only", "metadata_unchecked": "Metadata not checked",
}


def safe_csv(value):
    if isinstance(value, str) and (value.lstrip().startswith(("=", "+", "-", "@")) or value.startswith(("\t", "\r", "\n"))):
        return "'" + value
    return value


def html_report(report):
    esc = lambda x: html.escape(str(x), quote=True)
    total = report["entries"]
    counts = report["counts"]
    cards = "".join(f'<div class="card {esc(k)}"><span>{esc(LABELS[k])}</span><strong>{counts.get(k, 0):,}</strong></div>' for k in LABELS if counts.get(k, 0) or k in ("verified", "not_found", "different", "unknown"))
    issues = "".join("<li>" + esc(s) + "</li>" for s in report["source_errors"] + report["destination_errors"])
    options = '<option value="">All results</option>' + "".join(f'<option value="{esc(k)}">{esc(v)}</option>' for k, v in LABELS.items())
    records = "".join(
        '<tr data-status="' + esc(r["status"]) + '"><td><span class="badge ' + esc(r["status"]) + '">' + esc(LABELS[r["status"]]) + '</span></td><td><strong>' + esc(r["name"]) + '</strong><small>' + esc(r["origin"]) + (f' · member #{r["index"]}' if r["index"] is not None else "") + '</small></td><td>' + esc(r["category"]) + '</td><td class="num">' + f'{r["size"]:,}' + '</td><td>' + esc(r["detail"]) + '<small>' + esc(r["match"]) + '</small></td></tr>' for r in report["rows"]
    )
    verified = counts.get("verified", 0)
    percent = 100 * verified / total if total else 0
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline';"><title>ArchiveProof • Audit report</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;background:#0b1220;color:#e5edf9;font:15px/1.5 system-ui,sans-serif}}main{{max-width:1280px;margin:auto;padding:28px}}header{{display:flex;align-items:center;gap:12px}}.mark{{width:42px;height:42px;background:#1a3e48;color:#62e8c1;border:1px solid #337c75;border-radius:12px;display:grid;place-items:center;font-size:23px}}h1{{font-size:25px;margin:0}}.sub,small{{color:#98a8bd}}small{{display:block;overflow-wrap:anywhere;font-size:12px;margin-top:3px}}.panel,.card{{background:#131e30;border:1px solid #263650;border-radius:15px;padding:20px}}.hero{{margin:24px 0 16px}}.hero h2{{font-size:32px;margin:4px 0}}.track{{background:#32425b;height:9px;border-radius:9px;overflow:hidden;margin:16px 0}}.fill{{height:100%;background:#42d9ab;width:{percent:.3f}%}}.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px}}.card strong{{display:block;font-size:29px;margin-top:7px}}.verified{{color:#65dfb5}}.different{{color:#f5b96b}}.not_found{{color:#fa8890}}.unknown{{color:#d3bcff}}.indexed_only,.metadata_unchecked{{color:#a1bde8}}.alert{{border-left:3px solid #ebbc71;margin:16px 0;padding:12px 16px;background:#222337;color:#e6c997;border-radius:8px}}h3{{margin:0 0 12px}}.toolbar{{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:12px}}input,select{{color:#e5edf9;background:#0b1220;border:1px solid #354760;border-radius:9px;padding:11px;font:inherit}}input{{flex:1;min-width:170px}}.tablewrap{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;min-width:760px}}th,td{{text-align:left;padding:13px 10px;border-bottom:1px solid #263650;vertical-align:top}}th{{color:#a8b8ce;font-size:12px;text-transform:uppercase;letter-spacing:.05em}}td{{overflow-wrap:anywhere;max-width:350px}}.num{{white-space:nowrap;font-variant-numeric:tabular-nums}}.badge{{font-size:12px;font-weight:650}}footer{{color:#98a8bd;margin:20px 0;font-size:12px}}@media(max-width:600px){{main{{padding:16px}}.panel,.card{{padding:14px}}.hero h2{{font-size:25px}}}}
</style></head><body><main>
<header><div class="mark">✓</div><div><h1>ArchiveProof</h1><div class="sub">Migration audit · {esc(report["mode"])} · offline report</div></div></header>
<section class="panel hero"><div class="sub">BYTE-VERIFIED SOURCE ENTRIES</div><h2>{verified:,} / {total:,} <span class="sub">({percent:.1f}%)</span></h2><div class="track"><div class="fill"></div></div><div class="sub">{report["verified_unique_content"]:,} verified unique contents · {report["unique_readable_content"]:,} unique readable contents · {report["duplicate_source_entries"]:,} duplicate source entries</div></section>
<div class="cards">{cards}</div>
<div class="alert">{esc(report["warning"])}</div>
{('<section class="panel"><h3>Scan issues</h3><ul>'+issues+'</ul></section>') if issues else ""}
<section class="panel" style="margin-top:16px"><h3>Detailed inventory</h3><div class="toolbar"><input id="q" placeholder="Search paths or details" aria-label="Search"><select id="status" aria-label="Filter by status">{options}</select></div><p class="sub" id="visible">{total:,} entries</p><div class="tablewrap"><table><thead><tr><th>Status</th><th>Source entry</th><th>Category</th><th>Bytes</th><th>Evidence</th></tr></thead><tbody>{records}</tbody></table></div></section>
<footer>Generated locally by ArchiveProof. This file contains private filenames and should not be shared unintentionally.</footer></main>
<script>const q=document.getElementById('q'), s=document.getElementById('status'), rows=[...document.querySelectorAll('tbody tr')];function filter(){{let n=0;const term=q.value.toLowerCase();for(const r of rows){{const show=(!s.value||r.dataset.status===s.value)&&r.textContent.toLowerCase().includes(term);r.hidden=!show;if(show)n++;}}document.getElementById('visible').textContent=n.toLocaleString()+' entries';}}q.addEventListener('input',filter);s.addEventListener('change',filter);</script></body></html>"""


def save(report, directory):
    out = Path(directory)
    out.mkdir(mode=0o700, parents=False, exist_ok=False)
    # Exclusive creation; no existing report or original can be overwritten.
    with (out / "report.json").open("x", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=True, indent=2)
    cols = ["status", "category", "origin", "name", "index", "size", "sha256", "sha1", "detail", "match", "destination_copies", "error"]
    with (out / "report.csv").open("x", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for row in report["rows"]:
            w.writerow({k: safe_csv(row.get(k, "")) for k in cols})
    with (out / "report.html").open("x", encoding="utf-8") as f:
        f.write(html_report(report))
    return out / "report.html"
