"""Parse dmesg and common logcat text layouts."""
import re
from dataclasses import dataclass
from datetime import datetime

LEVELS = dict(zip("VDIWEFA", ("debug", "debug", "info", "warning", "error", "critical", "critical")))
KERNEL_LEVELS = ("critical", "critical", "critical", "error", "warning", "info", "info", "debug")
LOGCAT = re.compile(
    r"^\s*(?P<stamp>(?:\d{2}-\d{2} \d{2}:\d{2}:\d{2}\.\d+)|\d+\.\d+)"
    r"\s+\d+\s+\d+\s+(?P<level>[VDIWEFA])\s+(?P<tag>[^:]+):\s*(?P<body>.*)$"
)
KERNEL = re.compile(r"^\s*(?:<(?P<pri>\d{1,3})>)?\[\s*(?P<stamp>\d+(?:\.\d+)?)\s*\]\s*(?P<body>.*)$")
BRIEF = re.compile(r"^\s*(?P<level>[VDIWEFA])/(?P<tag>.*?)\(\s*\d+\):\s*(?P<body>.*)$")
NUMBER = re.compile(r"^\d+\.\d+$")


@dataclass(frozen=True)
class Record:
    line: int
    raw: str
    message: str
    tag: str = ""
    severity: str = ""
    clock: str = ""
    time: float | None = None
    recognized: bool = False


def parse(raw, line, numeric_logcat="monotonic"):
    raw = raw.rstrip("\r\n")
    match = LOGCAT.match(raw)
    if match:
        stamp, level, tag, body = match.group("stamp", "level", "tag", "body")
        clock = numeric_logcat
        if NUMBER.fullmatch(stamp):
            when = float(stamp)
        else:
            clock = "wall"
            try:
                value = datetime.strptime("2000-" + stamp, "%Y-%m-%d %H:%M:%S.%f")
                when = (value - datetime(2000, 1, 1)).total_seconds()
            except ValueError:
                when = None
        return Record(line, raw, body, tag.strip(), LEVELS[level], clock, when, True)
    match = KERNEL.match(raw)
    if match:
        pri, stamp, body = match.group("pri", "stamp", "body")
        tag, separator, message = body.partition(":")
        severity = KERNEL_LEVELS[int(pri) % 8] if pri else ""
        return Record(line, raw, message.strip() if separator else body,
                      tag.strip() if separator else "", severity, "monotonic", float(stamp), True)
    match = BRIEF.match(raw)
    if match:
        level, tag, body = match.group("level", "tag", "body")
        return Record(line, raw, body, tag.strip(), LEVELS[level], recognized=True)
    return Record(line, raw, raw)
