"""Renders a report (app/reports/build.py) as JSON, Markdown, HTML or PDF.

All three document formats are made from one outline (`outline`), a list of
sections holding paragraphs, key/value lists and tables, so they show the same
content in the same order.

The HTML report is one self-contained file: inline CSS, no scripts, no remote
resources, and a Content-Security-Policy that forbids both. Every value from
the firmware is escaped. The PDF uses fpdf2 with DejaVu Sans when the font is
installed (any Unicode text) and the PDF core font otherwise (Latin-1; other
characters become "?").
"""

from __future__ import annotations

import html
import json
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

FORMATS = {
    "json": ("application/json", "json"),
    "markdown": ("text/markdown; charset=utf-8", "md"),
    "html": ("text/html; charset=utf-8", "html"),
    "pdf": ("application/pdf", "pdf"),
}
CELL_CHARS = 300
FONT_DIRS = ("/usr/share/fonts/truetype/dejavu", "/usr/share/fonts/dejavu", "/usr/share/fonts/TTF", "/usr/local/share/fonts")


# --- Outline ---------------------------------------------------------------------------------------


@dataclass
class Table:
    headers: list[str]
    rows: list[list[str]]
    note: str | None = None
    widths: list[float] | None = None  # relative column widths, for the PDF


@dataclass
class Section:
    id: str
    title: str
    blocks: list[Any] = field(default_factory=list)  # str (paragraph) | list[tuple[str, str]] (key/value) | Table


def when(ms: int | None) -> str:
    if not ms:
        return ""
    return datetime.fromtimestamp(ms / 1000, tz=UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def size(n: int | None) -> str:
    if n is None:
        return ""
    value = float(n)
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024 or unit == "TiB":
            return f"{int(value)} B" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return str(n)


def text(value: Any, limit: int = CELL_CHARS) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float):
        return f"{value:.2f}"
    if isinstance(value, (list, tuple)):
        value = ", ".join(text(v, limit) for v in value)
    s = " ".join(str(value).replace("\x00", "").split())
    return s if len(s) <= limit else s[: limit - 1] + "…"


def hexnum(n: int | None) -> str:
    return "" if n is None else f"0x{n:x}"


def _more(capped: dict[str, Any], what: str) -> str | None:
    if capped.get("truncated"):
        return f"Showing {len(capped['items']):,} of {capped['total']:,} {what}. The JSON report or the app has the rest."
    return None


def outline(r: dict[str, Any]) -> list[Section]:
    out: list[Section] = []
    fw = r.get("firmware")
    summary = Section("summary", "Summary")
    kv = [("Project", text(r["project"]["name"])), ("Generated", when(r["report"]["generated_at"])), ("Generator", f"Firmware Playground {r['report']['generator_version']}")]
    if fw:
        kv += [("Firmware", text(fw["name"])), ("Size", size(fw["size"])), ("SHA-256", text(fw["sha256"])), ("Architecture", text(fw["architecture"]) or "unknown")]
    if "files" in r:
        kv.append(("Files", f"{sum(r['files']['by_type'].values()):,}"))
    if "executables" in r:
        kv.append(("ELF executables and libraries", f"{r['executables']['total']:,}"))
    if "components" in r:
        kv.append(("Software components", f"{r['components']['total']:,}"))
    if "vulnerabilities" in r:
        v = r["vulnerabilities"]
        kv.append(("Vulnerability matches", f"{v['total']:,}" + ("" if v.get("feeds") else " (no vulnerability feed imported)")))
    if "findings" in r:
        f = r["findings"]
        kv.append(("Findings", ", ".join(f"{f['by_severity'].get(s, 0)} {s.lower()}" for s in ("CRITICAL", "WARNING", "NOTICE", "INFORMATION"))))
    summary.blocks.append(kv)
    if r["project"].get("description"):
        summary.blocks.append(text(r["project"]["description"], 2000))
    out.append(summary)

    if "firmware" in r:
        s = Section("firmware", "Firmware metadata and hashes")
        if fw:
            s.blocks.append([
                ("File name", text(fw["name"])), ("Size", f"{size(fw['size'])} ({fw['size']:,} bytes)" if fw["size"] is not None else ""),
                ("MIME type", text(fw["mime"])), ("Detection", text(fw["detection"])), ("Architecture", text(fw["architecture"])),
                ("Entropy", text(fw["entropy"])), ("MD5", text(fw["md5"])), ("SHA-1", text(fw["sha1"])), ("SHA-256", text(fw["sha256"])),
                ("Detected", text(fw["detected"])), ("Uploaded", when(fw["uploaded_at"])), ("Analysis", text(fw["analysis_status"])),
            ])  # fmt: skip
        else:
            s.blocks.append("No firmware has been uploaded.")
        out.append(s)

    if "structures" in r:
        s = Section("structures", "Detected structures")
        regs = r["structures"]["regions"]
        if regs:
            s.blocks.append(Table(["Offset", "Size", "Kind", "Structure", "Description"],
                                  [[hexnum(x["offset"]), size(x["size"]), text(x["kind"]), text(x["label"]), text(x["description"])] for x in regs], widths=[1, 1, 1, 1.5, 4]))  # fmt: skip
        else:
            s.blocks.append("No structures were detected (discovery has not run, or the image is one unknown blob).")
        out.append(s)

    if "filesystems" in r:
        s = Section("filesystems", "Filesystems and archives")
        if r["filesystems"]:
            s.blocks.append(Table(["Path", "Type", "Detection", "Offset", "Size", "Files"],
                                  [[text(x["path"]), text(x["type"]), text(x["detection"]), hexnum(x["offset"]), size(x["size"]), f"{x['files']:,}"] for x in r["filesystems"]],
                                  widths=[3, 1.2, 3, 1, 1, 0.8]))  # fmt: skip
        else:
            s.blocks.append("No filesystems or archives were found.")
        out.append(s)

    if "files" in r:
        s = Section("files", "Files")
        f = r["files"]
        s.blocks.append([("Stored bytes", size(f["total_bytes"])), *((k, f"{v:,}") for k, v in f["by_type"].items())])
        lst = f["list"]
        if lst["items"]:
            s.blocks.append(Table(["Path", "Type", "Size", "SHA-256"], [[text(x["path"]), text(x["type"]), size(x["size"]), text(x["sha256"])] for x in lst["items"]],
                                  note=_more(lst, "files"), widths=[4, 1.2, 1, 4]))  # fmt: skip
        out.append(s)

    if "executables" in r:
        s = Section("executables", "Executables")
        ex = r["executables"]
        if ex["items"]:
            s.blocks.append(Table(
                ["Path", "Architecture", "Type", "Stripped", "NX", "PIE", "RELRO", "Canary", "Fortify"],
                [[text(x["path"]), text(x["architecture"]), text(x["type"]), text(x["stripped"]), text(x["nx"]), text(x["pie"]), text(x["relro"]), text(x["canary"]), text(x["fortify"])]
                 for x in ex["items"]],
                note=_more(ex, "executables"), widths=[4, 1.6, 0.8, 0.8, 0.6, 0.6, 0.8, 0.8, 0.8],
            ))  # fmt: skip
        else:
            s.blocks.append("No ELF files were found.")
        out.append(s)

    if "architectures" in r:
        s = Section("architectures", "Architectures")
        s.blocks.append(Table(["Architecture", "Artifacts"], [[text(k), f"{v:,}"] for k, v in r["architectures"].items()]) if r["architectures"] else "No architecture was detected.")
        out.append(s)

    if "dependencies" in r:
        s = Section("dependencies", "Dependencies")
        d = r["dependencies"]
        if d["libraries"]:
            s.blocks.append(Table(["Library", "Needed by", "Found in the firmware"], [[text(x["name"]), f"{x['used_by']:,}", text(x["found"])] for x in d["libraries"]]))
        else:
            s.blocks.append("No shared-library dependencies were recorded.")
        if d["edges"]["items"]:
            s.blocks.append(Table(["Executable", "Library file"], [[text(x["from"]), text(x["to"])] for x in d["edges"]["items"]], note=_more(d["edges"], "links")))
        out.append(s)

    if "strings" in r:
        s = Section("strings", "Strings")
        st = r["strings"]
        if st.get("counts"):
            s.blocks.append([("Strings in the firmware image", f"{st.get('total') or 0:,}"), *((text(k), f"{v:,}") for k, v in st["counts"].items())])
        notable = st["notable"]
        if notable["items"]:
            s.blocks.append(Table(["Severity", "Finding", "Value", "File"], [[text(x["severity"]), text(x["title"]), text(x["value"], 160), text(x["path"])] for x in notable["items"]],
                                  note=_more(notable, "notable strings"), widths=[1, 2, 4, 2]))  # fmt: skip
        if not st.get("counts") and not notable["items"]:
            s.blocks.append("The strings analyzer has not run on this firmware.")
        out.append(s)

    if "findings" in r:
        s = Section("findings", "Findings")
        f = r["findings"]
        if f["items"]:
            s.blocks.append([(k, f"{v:,}") for k, v in sorted(f["by_source"].items())])
            s.blocks.append(Table(["Severity", "Source", "Finding", "Value", "File"],
                                  [[text(x["severity"]), text(x["source"]), text(x["title"]), text(x["value"], 160), text(x["path"])] for x in f["items"]],
                                  note=_more(f, "findings"), widths=[1, 1.4, 3, 3, 2.5]))  # fmt: skip
        else:
            s.blocks.append("No findings.")
        out.append(s)

    if "yara" in r:
        s = Section("yara", "YARA matches")
        y = r["yara"]
        if y["items"]:
            s.blocks.append(Table(["Rule", "Matches"], [[text(k), f"{v:,}"] for k, v in y["rules"].items()]))
            s.blocks.append(Table(["Rule", "Severity", "File", "Offset"], [[text(x["category"].removeprefix("yara:")), text(x["severity"]), text(x["path"]), hexnum(x["offset"])] for x in y["items"]],
                                  note=_more(y, "matches")))  # fmt: skip
        else:
            s.blocks.append("No YARA rule matched (or YARA has not run).")
        out.append(s)

    if "entropy" in r:
        s = Section("entropy", "Entropy regions")
        e = r["entropy"]
        if e["regions"]["items"]:
            s.blocks.append([("Overall entropy", text(e["overall"])), ("Window", size(e["window"]))])
            s.blocks.append(Table(["Offset", "Size", "Class", "Mean", "Max"], [[hexnum(x["offset"]), size(x["size"]), text(x["class"]), text(x["mean"]), text(x["max"])] for x in e["regions"]["items"]],
                                  note=_more(e["regions"], "regions")))  # fmt: skip
        else:
            s.blocks.append("The entropy analyzer has not run on this firmware.")
        out.append(s)

    if "components" in r:
        s = Section("components", "Software components")
        c = r["components"]
        if c["items"]:
            s.blocks.append(f"Inventory built {when(c['built_at'])}. Components are identified from version strings, file names, package databases and release files.")
            s.blocks.append(Table(["Component", "Version", "Type", "Confidence", "CPE", "Licences", "CVEs", "Found at"],
                                  [[text(x["name"]), text(x["version"]), text(x["kind"]), text(x["confidence"]), text(x["cpe"]), text(x["licenses"]), str(x["vulnerabilities"]), text(x["paths"][:3])] for x in c["items"]],
                                  note=_more(c, "components"), widths=[1.6, 1, 1.1, 1, 3.4, 1.4, 0.6, 3]))  # fmt: skip
        else:
            s.blocks.append("No components identified yet. The inventory is built after analysis, or from the Components tab.")
        out.append(s)

    if "vulnerabilities" in r:
        s = Section("vulnerabilities", "Vulnerabilities")
        v = r["vulnerabilities"]
        if not v.get("feeds"):
            s.blocks.append("No vulnerability feed has been imported, so components were not matched to CVEs. Import an NVD JSON feed under Components.")
        elif v["items"]:
            s.blocks.append("Matched by CPE vendor, product and version range. A match means the version is in a listed range; "
                            "it does not prove the vulnerable code is present or reachable.")  # fmt: skip
            s.blocks.append([(k, f"{n:,}") for k, n in v["by_severity"].items()])
            s.blocks.append(Table(["CVE", "Severity", "Score", "Component", "Version", "Affected", "Summary"],
                                  [[text(x["cve"]), text(x["severity"]), text(x["score"]), text(x["component"]), text(x["version"]), text(x["range"]), text(x["summary"], 220)] for x in v["items"]],
                                  note=_more(v, "matches"), widths=[1.4, 0.9, 0.6, 1.2, 0.9, 1.3, 6]))  # fmt: skip
        else:
            s.blocks.append("No component matched a vulnerability in the imported feeds.")
        out.append(s)

    if "jobs" in r:
        s = Section("jobs", "Analysis jobs")
        j = r["jobs"]
        s.blocks.append(Table(["Tool", "Status", "Started", "Seconds", "Result"],
                              [[text(x["tool"]), text(x["status"]), when(x["started_at"]), text(x["seconds"]), text(x["error"] or x["output"], 200)] for x in j["items"]],
                              note=_more(j, "jobs"), widths=[1.4, 0.8, 1.8, 0.7, 6]))  # fmt: skip
        out.append(s)

    if "tools" in r:
        s = Section("tools", "Tool versions")
        t = r["tools"]
        s.blocks.append(Table(["Tool", "Kind", "Installed", "Version", "Note"], [[text(x.get("name")), text(x.get("kind")), text(x.get("installed")), text(x.get("version")), text(x.get("note"), 160)] for x in t["installed"]],
                              widths=[1.6, 0.8, 0.8, 2, 4]))  # fmt: skip
        if t["analyzers_used"]:
            s.blocks.append(Table(["Analyzer", "Version", "Tools", "Results"], [[text(x["analyzer"]), text(x["version"]), text(x["tools"]), f"{x['results']:,}"] for x in t["analyzers_used"]],
                                  widths=[1.6, 0.8, 4, 0.8]))  # fmt: skip
        out.append(s)
    return out


def title(r: dict[str, Any]) -> str:
    return f"Firmware report: {r['project']['name']}"


# --- JSON -------------------------------------------------------------------------------------------


def render_json(r: dict[str, Any]) -> bytes:
    return json.dumps(r, indent=2, ensure_ascii=False, default=str).encode()


# --- Markdown ---------------------------------------------------------------------------------------


def _md(value: str) -> str:
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("`", "\\`").replace("<", "&lt;").replace(">", "&gt;").replace("*", "\\*").replace("_", "\\_")


def render_markdown(r: dict[str, Any]) -> bytes:
    lines = [f"# {_md(title(r))}", ""]
    for s in outline(r):
        lines += [f"## {s.title}", ""]
        for b in s.blocks:
            if isinstance(b, str):
                lines += [_md(b), ""]
            elif isinstance(b, list):
                lines += [f"- **{_md(k)}:** {_md(v)}" for k, v in b] + [""]
            elif isinstance(b, Table):
                lines.append("| " + " | ".join(_md(h) for h in b.headers) + " |")
                lines.append("|" + "|".join(" --- " for _ in b.headers) + "|")
                lines += ["| " + " | ".join(_md(c) for c in row) + " |" for row in b.rows]
                lines.append("")
                if b.note:
                    lines += [f"_{_md(b.note)}_", ""]
    return "\n".join(lines).encode()


# --- HTML -------------------------------------------------------------------------------------------

_CSS = """
:root{--bg:#fff;--fg:#1b1d21;--muted:#5b6270;--line:#d9dde3;--head:#f3f5f8;--accent:#0070f2;--crit:#b3261e;--warn:#8a5a00;}
@media (prefers-color-scheme: dark){:root{--bg:#14161a;--fg:#e6e8eb;--muted:#9aa3af;--line:#2c313a;--head:#1d2127;--accent:#6aa9ff;--crit:#ff8a80;--warn:#ffcc80;}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:1200px;margin:0 auto;padding:24px 16px 64px}h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 8px;padding-bottom:4px;border-bottom:1px solid var(--line)}
nav{display:flex;flex-wrap:wrap;gap:4px 12px;margin:8px 0 16px}nav a{color:var(--accent);text-decoration:none}nav a:hover{text-decoration:underline}
dl{display:grid;grid-template-columns:max-content 1fr;gap:2px 16px;margin:8px 0}dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere}
.wrap{overflow-x:auto;margin:8px 0}table{border-collapse:collapse;width:100%;font-size:13px}th,td{border:1px solid var(--line);padding:4px 6px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:var(--head);position:sticky;top:0}.note{color:var(--muted);font-style:italic}.sev-CRITICAL,.sev-HIGH{color:var(--crit);font-weight:600}.sev-WARNING,.sev-MEDIUM{color:var(--warn)}
footer{color:var(--muted);margin-top:40px;font-size:12px}@media print{nav{display:none}th{position:static}main{max-width:none}}
"""


def _cell(value: str) -> str:
    v = html.escape(value)
    if value in ("CRITICAL", "HIGH", "WARNING", "MEDIUM"):
        return f'<span class="sev-{v}">{v}</span>'
    return v


def render_html(r: dict[str, Any]) -> bytes:
    sections = outline(r)
    parts = [
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">",
        '<meta name="referrer" content="no-referrer">',
        f"<title>{html.escape(title(r))}</title><style>{_CSS}</style></head><body><main>",
        f"<h1>{html.escape(title(r))}</h1>",
        "<nav>" + "".join(f'<a href="#{s.id}">{html.escape(s.title)}</a>' for s in sections) + "</nav>",
    ]
    for s in sections:
        parts.append(f'<section id="{s.id}"><h2>{html.escape(s.title)}</h2>')
        for b in s.blocks:
            if isinstance(b, str):
                parts.append(f"<p>{html.escape(b)}</p>")
            elif isinstance(b, list):
                parts.append("<dl>" + "".join(f"<dt>{html.escape(k)}</dt><dd>{html.escape(v)}</dd>" for k, v in b) + "</dl>")
            elif isinstance(b, Table):
                head = "".join(f"<th>{html.escape(h)}</th>" for h in b.headers)
                body = "".join("<tr>" + "".join(f"<td>{_cell(c)}</td>" for c in row) + "</tr>" for row in b.rows)
                parts.append(f'<div class="wrap"><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>')
                if b.note:
                    parts.append(f'<p class="note">{html.escape(b.note)}</p>')
        parts.append("</section>")
    parts.append(f"<footer>Generated by Firmware Playground {html.escape(str(r['report']['generator_version']))} on {html.escape(when(r['report']['generated_at']))}.</footer>")
    parts.append("</main></body></html>")
    return "\n".join(parts).encode()


# --- PDF --------------------------------------------------------------------------------------------


def _font_path(name: str) -> Path | None:
    configured = os.environ.get("FP_REPORT_FONT_DIR")
    for d in ([configured] if configured else []) + list(FONT_DIRS):
        p = Path(d) / name
        if p.is_file():
            return p
    return None


def render_pdf(r: dict[str, Any]) -> bytes:
    from fpdf import FPDF
    from fpdf.fonts import FontFace

    pdf = FPDF(orientation="landscape", format="A4")
    pdf.set_auto_page_break(True, margin=12)
    pdf.set_margins(12, 12, 12)
    regular, bold = _font_path("DejaVuSans.ttf"), _font_path("DejaVuSans-Bold.ttf")
    if regular and bold:
        pdf.add_font("Body", "", str(regular))
        pdf.add_font("Body", "B", str(bold))
        family = "Body"

        def t(s: str) -> str:
            return s
    else:
        family = "Helvetica"

        def t(s: str) -> str:
            return s.replace("…", "...").replace("–", "-").replace("—", "-").encode("latin-1", "replace").decode("latin-1")

    pdf.set_title(t(title(r)))
    pdf.set_creator(f"Firmware Playground {r['report']['generator_version']}")
    pdf.add_page()
    pdf.set_font(family, "B", 16)
    pdf.multi_cell(0, 8, t(title(r)), new_x="LMARGIN", new_y="NEXT")
    width = pdf.epw
    heading = FontFace(emphasis="BOLD", fill_color=(235, 238, 242))
    for s in outline(r):
        pdf.ln(3)
        pdf.set_font(family, "B", 12)
        pdf.multi_cell(0, 7, t(s.title), new_x="LMARGIN", new_y="NEXT")
        for b in s.blocks:
            if isinstance(b, str):
                pdf.set_font(family, "", 9)
                pdf.multi_cell(0, 5, t(b), new_x="LMARGIN", new_y="NEXT")
            elif isinstance(b, list):
                pdf.set_font(family, "", 9)
                with pdf.table(col_widths=(1, 3), first_row_as_headings=False, line_height=4.6, width=width, borders_layout="HORIZONTAL_LINES") as table:
                    for k, v in b:
                        row = table.row()
                        row.cell(t(k))
                        row.cell(t(v))
            elif isinstance(b, Table) and b.rows:
                pdf.set_font(family, "", 7)
                with pdf.table(col_widths=tuple(b.widths or [1] * len(b.headers)), headings_style=heading, line_height=3.8, width=width, repeat_headings=1) as table:
                    head = table.row()
                    for h in b.headers:
                        head.cell(t(h))
                    for cells in b.rows:
                        row = table.row()
                        for c in cells:
                            row.cell(t(c))
                if b.note:
                    pdf.set_font(family, "", 8)
                    pdf.multi_cell(0, 4.5, t(b.note), new_x="LMARGIN", new_y="NEXT")
            pdf.ln(1.5)
    return bytes(pdf.output())


def render(r: dict[str, Any], fmt: str) -> bytes:
    if fmt == "json":
        return render_json(r)
    if fmt == "markdown":
        return render_markdown(r)
    if fmt == "html":
        return render_html(r)
    if fmt == "pdf":
        return render_pdf(r)
    raise ValueError(f"unknown report format {fmt!r}")
