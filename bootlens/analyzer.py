"""Evidence-based findings and per-source timing."""
import re
from collections import Counter
from pathlib import Path

from .parser import parse

SEVERITY = {"critical": 0, "error": 1, "warning": 2}
RULES = [
    ("kernel-panic", "Kernel", "critical", r"kernel panic|unable to mount root fs",
     "The kernel reported a fatal boot condition.",
     "Inspect the preceding kernel messages for the subsystem that triggered the panic."),
    ("kernel-fault", "Kernel", "error", r"kernel oops|\boops:|unable to handle kernel|\bBUG:|I/O error",
     "A kernel fault or storage error may interrupt initialization.",
     "Inspect the kernel trace and the affected device or filesystem."),
    ("selinux-denial", "SELinux", "warning", r"\bavc:\s*denied\b",
     "SELinux recorded a denied access. Its effect depends on enforcement and the operation involved.",
     "Check the source domain, target label and permission against the intended access."),
    ("firmware-load", "Firmware", "error",
     r"firmware.{0,120}(?:failed|missing|not found|error)|(?:failed|unable) to (?:load|request) firmware",
     "A firmware request appears to have failed. A later fallback may recover.",
     "Check the requested firmware filename and whether the image contains the expected firmware."),
    ("driver-probe", "Driver", "warning", r"\bprobe\b.{0,55}(?:fail|error|timed out)|"
     r"\bdriver\b.{0,55}(?:fail|timed out)|failed to initialize (?:the )?driver",
     "A driver reported an initialization problem that may delay dependent services.",
     "Check the device configuration and for a later successful probe or retry."),
    ("service-crash", "Service", "error",
     r"\bservice\s+['\"][^'\"]+['\"].{0,70}(?:exited with status [1-9]\d*|killed by signal|crash)"
     r"|\bFATAL EXCEPTION\b",
     "A process failed or exited unexpectedly during the captured interval.",
     "Find the first failure and check whether subsequent restarts recovered."),
]
RULES = [(key, category, level, re.compile(pattern, re.I), why, action)
         for key, category, level, pattern, why, action in RULES]
MARKERS = [
    ("Kernel", re.compile(r"^Linux version\b", re.I)),
    ("Init", re.compile(r"^init first stage started!?$|^init:\s*init first stage started!?$", re.I)),
    ("Zygote", re.compile(r"^(?:init:\s*)?starting service ['\"]zygote(?:64)?['\"]", re.I)),
    ("System server", re.compile(r"^(?:SystemServer:\s*)?(?:Entered the Android system server|SystemServer is starting)\b", re.I)),
    ("Boot complete", re.compile(r"^(?:\[[^\]]+\]\s*)?(?:sys\.boot_completed\s*=\s*1\s*$|boot_progress_enable_screen\s*:\s*\d+\s*$)", re.I)),
]
DURATION = re.compile(r"\b(?:took|completed in)\s+(\d+(?:\.\d+)?)\s*(ms|us|µs|s)\b", re.I)
AUDIT_ID = re.compile(r"audit\([\d.:]+\)")
EXPLICIT = re.compile(r"^\s*(?:\[\s*)?(CRITICAL|FATAL|ERROR|WARNING|WARN)\b", re.I)


def classify(record):
    body = record.message
    combined = f"{record.tag}: {body}" if record.tag else body
    for key, category, level, pattern, why, action in RULES:
        if pattern.search(combined):
            if key == "selinux-denial" and "permissive=1" in combined:
                why = "SELinux logged a permissive denial. This event did not block the operation."
            return key, category, min((level, record.severity), key=lambda item: SEVERITY.get(item, 99)), why, action
    explicit = EXPLICIT.search(body) or EXPLICIT.search(combined)
    level = record.severity
    if explicit:
        value = explicit[1].lower()
        level = {"fatal": "critical", "warn": "warning"}.get(value, value)
        level = min((level, record.severity), key=lambda item: SEVERITY.get(item, 99))
    if level in SEVERITY:
        category = "Kernel" if record.raw.lstrip().startswith(("[", "<")) and record.time is not None and not record.tag == "init" else "Other"
        return ("log-priority", category, level,
                "The log records a warning or failure. Its boot impact needs surrounding context.",
                "Inspect nearby messages from the same component.")


def evidence(record):
    return {"line": record.line, "text": record.raw}


def timing(records, slow_stage, slow_operation):
    marked = []
    operations = []
    seen = set()
    previous = None
    for record in records:
        combined = f"{record.tag}: {record.message}" if record.tag else record.message
        for name, pattern in MARKERS:
            if pattern.search(combined) or pattern.search(record.message):
                if name not in seen or name == "Boot complete":
                    marked.append((name, record))
                    seen.add(name)
                break
        match = DURATION.search(record.message)
        if match and (record.tag.lower() in {"init", "systemserver", "systemservertiming",
                                             "systemserversvcmgr", "zygote"} or
                      record.message.startswith("init: ")):
            seconds = round(float(match[1]) * {"ms": .001, "us": .000001, "µs": .000001, "s": 1}[match[2].lower()], 9)
            if seconds >= slow_operation:
                operations.append({"seconds": seconds, **evidence(record)})

    stages = []
    conflicts = []
    boot_seconds = None
    completion = None
    for name, record in marked:
        if name == "Boot complete":
            kind = "sys.boot_completed" if "sys.boot_completed" in record.raw else "screen-enable proxy"
            if completion is None or (completion["kind"] != "sys.boot_completed" and kind == "sys.boot_completed"):
                completion = {"kind": kind, **evidence(record)}
                if kind == "sys.boot_completed" and record.clock == "monotonic" and record.time is not None:
                    boot_seconds = round(record.time, 6)
        if record.time is None:
            continue
        if previous:
            old_name, old = previous
            if old_name == "Boot complete":
                continue
            if old.clock != record.clock or record.time < old.time:
                conflicts.append(record.line)
            elif MARKER_ORDER[old_name] < MARKER_ORDER[name]:
                duration = round(record.time - old.time, 6)
                stages.append({"from": old_name, "to": name, "seconds": duration,
                               "slow": duration >= slow_stage, "start": evidence(old),
                               "end": evidence(record)})
        previous = name, record
    if conflicts:
        boot_seconds = None
    return {"boot_seconds": boot_seconds, "completion": completion, "stages": stages,
            "slow_operations": sorted(operations, key=lambda item: -item["seconds"]),
            "clock_conflict_lines": conflicts}


MARKER_ORDER = {name: index for index, (name, _) in enumerate(MARKERS)}


def analyze(paths, slow_stage=8.0, slow_operation=1.0, numeric_logcat="monotonic"):
    sources = []
    findings = {}
    for index, path in enumerate(paths, 1):
        path = Path(path)
        source_id = f"log-{index}"
        with path.open(encoding="utf-8-sig", errors="replace") as stream:
            records = [parse(raw, line, numeric_logcat) for line, raw in enumerate(stream, 1) if raw.strip()]
        source = {"id": source_id, "name": path.name, "lines": len(records),
                  "recognized_lines": sum(record.recognized for record in records),
                  **timing(records, slow_stage, slow_operation)}
        sources.append(source)
        for record in records:
            finding = classify(record)
            if not finding:
                continue
            rule, category, level, why, action = finding
            normalized = AUDIT_ID.sub("audit(…)", record.message)
            key = source_id, rule, record.tag, normalized
            entry = findings.setdefault(key, {
                "rule": rule, "category": category, "severity": level, "interpretation": why,
                "recommendation": action, "source_id": source_id, "source": path.name,
                "occurrences": 0, "evidence": [],
            })
            entry["severity"] = min((level, entry["severity"]), key=SEVERITY.get)
            entry["occurrences"] += 1
            if len(entry["evidence"]) < 5:
                entry["evidence"].append(evidence(record))
    issues = sorted(findings.values(), key=lambda item: (SEVERITY[item["severity"]], -item["occurrences"]))
    for index, issue in enumerate(issues, 1):
        issue["id"] = f"issue-{index}"
    return {"schema_version": 1, "sources": sources, "issues": issues,
            "summary": {"issue_count": len(issues), "occurrences": sum(issue["occurrences"] for issue in issues),
                        "by_severity": dict(Counter(issue["severity"] for issue in issues)),
                        "by_category": dict(Counter(issue["category"] for issue in issues))},
            "thresholds": {"stage_seconds": slow_stage, "operation_seconds": slow_operation},
            "numeric_logcat_clock": numeric_logcat}
