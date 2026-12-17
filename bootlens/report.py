"""Render a self-contained report. All log-derived text is escaped."""
from html import escape

CSS = """
:root{color-scheme:dark;--bg:#0c1017;--card:#141c28;--line:#2c394c;--text:#ecf3fb;--muted:#aebdd0;--mint:#85ebce}
*{box-sizing:border-box}body{margin:0;background:var(--bg);font:16px/1.55 system-ui,sans-serif;color:var(--text)}
main{max-width:1120px;margin:auto;padding:42px 24px 56px}header{border-bottom:1px solid var(--line);padding-bottom:28px}
.brand,.severity{font:700 .8rem ui-monospace,monospace;letter-spacing:.08em;text-transform:uppercase;color:var(--mint)}
h1{font-size:clamp(2rem,6vw,3.8rem);letter-spacing:-.055em;line-height:1.06;margin:12px 0}h2{margin:32px 0 14px}h3{margin:.25rem 0}
p{margin:.45rem 0;color:var(--muted)}.metrics{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:24px 0}
.metric,article,.source{border:1px solid var(--line);border-radius:14px;background:var(--card);padding:16px;margin-bottom:10px;min-width:0;overflow-wrap:anywhere}
.metric strong{display:block;font-size:1.8rem}.metric span,small{color:var(--muted)}.critical{color:#ff9b9a}.error{color:#ffbe9a}.warning{color:#ffdc85}
.controls{display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin:12px 0}select,input{padding:8px;color:var(--text);background:var(--card);border:1px solid var(--line);border-radius:7px;font:inherit}
summary{cursor:pointer;color:var(--mint);margin-top:9px}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:var(--bg);padding:10px;border-radius:8px}
.track{height:8px;background:var(--line);border-radius:9px;margin:5px 0 12px}.track span{display:block;height:100%;background:var(--mint);border-radius:9px}.track .slow{background:#ffcf79}
footer{margin-top:28px;color:var(--muted)}code{overflow-wrap:anywhere}
"""
SCRIPT = """
const controls = document.querySelector('.controls');
controls.hidden = false;
const severity = document.querySelector('#severity');
const query = document.querySelector('#query');
const cards = Array.from(document.querySelectorAll('.finding'));
function filter() {
  let shown = 0;
  for (const card of cards) {
    card.hidden = (severity.value !== 'all' && severity.value !== card.dataset.severity)
      || !card.textContent.toLowerCase().includes(query.value.trim().toLowerCase());
    if (!card.hidden) shown++;
  }
  document.querySelector('#match-count').textContent = shown + ' of ' + cards.length + ' findings';
}
controls.addEventListener('input', filter);
filter();
"""


def raw(item):
    return f'<pre>Line {item["line"]} · {escape(item["text"])}</pre>'


def source_section(source):
    title = escape(source["name"])
    seconds = source["boot_seconds"]
    completion = source["completion"]
    status = "Boot completion marker unavailable in this capture."
    if seconds is not None:
        status = f"{seconds:g} s from the boot-relative clock to sys.boot_completed."
    elif completion:
        status = f'Observed {escape(completion["kind"])}. Boot-relative duration unavailable.'
    stages = []
    if source["clock_conflict_lines"]:
        status += " Some markers span incompatible or reversed clocks."
    longest = max((stage["seconds"] for stage in source["stages"]), default=0) or 1
    for stage in source["stages"]:
        width = 100 * stage["seconds"] / longest
        flag = " · Slow interval" if stage["slow"] else ""
        stage_class = "slow" if stage["slow"] else ""
        label = escape(stage["from"] + " → " + stage["to"])
        stages.append(f'<details><summary>{label} · {stage["seconds"]:g} s{flag}</summary>'
                      f'{raw(stage["start"])}{raw(stage["end"])}</details>'
                      f'<div class="track" aria-hidden="true"><span class="{stage_class}" style="width:{width:.3f}%"></span></div>')
    timeline = "".join(stages) or '<p>No comparable milestone intervals.</p>'
    operations = "".join(f'<details><summary>Reported duration · {item["seconds"]:g} s</summary>'
                         f'{raw(item)}</details>' for item in source["slow_operations"])
    if operations:
        operations = "<h3>Slow operations</h3>" + operations
    proof = f'<details><summary>Completion evidence</summary>{raw(completion)}</details>' if completion else ""
    return (f'<section class="source"><h3>{title}</h3><p>{status}</p>'
            f'<small>{source["recognized_lines"]} of {source["lines"]} nonblank lines matched a supported layout</small>'
            f'{proof}{timeline}{operations}</section>')


def render_html(report):
    summary = report["summary"]
    metrics = [("Distinct findings", summary["issue_count"]), ("Log occurrences", summary["occurrences"])]
    metrics += [(level.title(), summary["by_severity"].get(level, 0))
                for level in ("critical", "error", "warning")]
    tiles = "".join(f'<div class="metric"><strong>{value}</strong><span>{label}</span></div>' for label, value in metrics)
    groups = "".join(f'<li>{escape(category)} · {count}</li>' for category, count in sorted(summary["by_category"].items()))
    categories = f'<ul>{groups}</ul>' if groups else ""
    findings = []
    for issue in report["issues"]:
        level = issue["severity"]
        proof = "".join(map(raw, issue["evidence"]))
        findings.append(
            f'<article class="finding" data-severity="{level}"><div class="severity {level}">{level}</div>'
            f'<h3>{escape(issue["category"])} · {escape(issue["rule"].replace("-", " ").capitalize())}</h3>'
            f'<small>{escape(issue["source"])} · {issue["occurrences"]} occurrence(s)</small>'
            f'<p>{escape(issue["interpretation"])}</p><p><strong>Next check</strong> '
            f'{escape(issue["recommendation"])}</p>'
            f'<details><summary>Log evidence ({len(issue["evidence"])} shown)</summary>{proof}</details></article>'
        )
    timeline = "".join(map(source_section, report["sources"]))
    cards = "".join(findings) or "<p>No rules matched the supplied logs.</p>"
    stage = report["thresholds"]["stage_seconds"]
    operation = report["thresholds"]["operation_seconds"]
    return f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>BootLens · Android Boot Diagnostic Report</title><style>{CSS}</style>
<main><header><div class="brand">BootLens</div><h1>Android Boot Diagnostic Report</h1>
<p>Boot timing, log evidence and recommended checks.</p></header>
<div class="metrics">{tiles}</div>{categories}
<h2>Boot timeline</h2><p>Slow thresholds · Stage ≥ {stage:g} s · Operation ≥ {operation:g} s</p>{timeline}
<h2>Findings</h2><div class="controls" hidden style="display:none">
<label for="severity">Severity</label><select id="severity"><option value="all">All</option>
<option value="critical">Critical</option><option value="error">Error</option><option value="warning">Warning</option></select>
<label for="query">Search</label><input id="query" type="search" placeholder="Component or log text">
<small id="match-count" aria-live="polite"></small></div>{cards}
<footer>Timing is evaluated per capture. Milestone intervals can include parallel work.
Missing completion evidence can also result from incomplete log collection.</footer></main>
<script>document.querySelector('.controls').style.removeProperty('display');{SCRIPT}</script></html>"""
