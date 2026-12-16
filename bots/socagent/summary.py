"""The summary helpers every socagent gatherer shares: log-derived values made safe for one line, rows tallied into one
line per entity, and the character cap. Pure functions; no source is called here."""

import importlib.util
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib"))


def _own_grading():
    """socagent's grading.py by path, under a private name: several agents have a `grading` module, and whichever one
    `import grading` would find first is not necessarily this one."""
    spec = importlib.util.spec_from_file_location("socagent_grading_shared", Path(__file__).resolve().parent / "grading.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


grading = _own_grading()

SUMMARY_CAP = 6000  # characters of summary the model gets from one source alone
ENTITY_LINES = 8  # lines per section (sources, destinations, rules, zones)
CONTROL = re.compile(r"[\x00-\x1f\x7f]+")


def iso(moment: float | None) -> str:
    """Epoch seconds as `YYYY-MM-DDTHH:MM:SSZ`, or `?`."""
    return "?" if moment is None else datetime.fromtimestamp(moment, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def clean(value, cap: int = 80) -> str:
    """A log-derived value made safe for one summary line: unwrapped, control characters and newlines gone, `<` escaped
    (so it cannot close a tag), capped."""
    text = CONTROL.sub(" ", str(grading.unwrap(value) if value is not None else "")).strip().replace("<", "\\u003c")
    return text[:cap] or "-"


def tally(rows: list, field: str, hour_start: float, peer: str | None = None, extra: tuple = ()) -> list[dict]:
    """Rows grouped by `field` (one entity per group), busiest first: count, last-hour count, first and last seen, and the
    distinct values of `peer` and of each `extra` field (ports, rules, zones...). A row may carry `weight` (a log line
    that stands for several events); it counts that many times."""
    groups: dict[str, dict] = {}
    for row in rows:
        key = clean(row.get(field))
        if key == "-":
            continue
        moment = grading.row_time(row)
        weight = row.get("weight", 1)
        group = groups.setdefault(key, {"value": key, "count": 0, "last_hour": 0, "first": None, "last": None, "peers": Counter(), **{name: Counter() for name in extra}})
        group["count"] += weight
        if moment is not None:
            group["last_hour"] += weight if moment > hour_start else 0
            group["first"] = moment if group["first"] is None else min(group["first"], moment)
            group["last"] = moment if group["last"] is None else max(group["last"], moment)
        if peer and row.get(peer) not in (None, ""):
            group["peers"][clean(row.get(peer))] += weight
        for name in extra:
            if row.get(name) not in (None, ""):
                group[name][clean(row.get(name), 40)] += weight
    return sorted(groups.values(), key=lambda group: (-group["count"], group["value"]))


def top(counter: Counter, shown: int = 3) -> str:
    """The `shown` most common values of a Counter, comma-separated, with `+N more`."""
    names = [name for name, _ in counter.most_common(shown)]
    return (",".join(names) or "-") + (f" (+{len(counter) - shown} more)" if len(counter) > shown else "")


def entity_lines(label: str, noun: str, groups: list[dict], peer_label: str, extra: dict) -> list[str]:
    """One line per entity: `<label> <value> <noun>=N last_hour=M first=.. last=.. <peer_label>=.. <extra>=..`,
    at most ENTITY_LINES, then a count of what was left out."""
    lines = []
    for group in groups[:ENTITY_LINES]:
        parts = [f"{label} {group['value']}", f"{noun}={group['count']}", f"last_hour={group['last_hour']}", f"first={iso(group['first'])}", f"last={iso(group['last'])}"]
        if peer_label:
            parts.append(f"{peer_label}={top(group['peers'])}")
        parts += [f"{name}={top(group[field])}" for name, field in extra.items()]
        lines.append(" ".join(parts))
    if len(groups) > ENTITY_LINES:
        lines.append(f"{label} ... {len(groups) - ENTITY_LINES} more not listed")
    return lines


def capped(lines: list[str], cap: int = SUMMARY_CAP) -> str:
    """The summary lines joined, cut at `cap` characters on a line boundary with a note saying so."""
    text = "\n".join(lines)
    if len(text) <= cap:
        return text
    cut = text[:cap].rsplit("\n", 1)[0]
    return cut + f"\n[summary cut at {len(cut)} characters: more in the data than shown]"


def pairs_from(rows: list, shown: int = 3) -> list[dict]:
    """The busiest (source, destination) pairs in the rows, as leads for the live-state and context sources: each with
    the most common port, protocol, zones and firewall seen for it (any of them may be missing)."""
    groups: dict[tuple, dict] = {}
    for row in rows:
        source, destination = row.get("source_ip"), row.get("destination_ip")
        if not source or not destination:
            continue
        group = groups.setdefault((clean(source), clean(destination)), {"count": 0, **{name: Counter() for name in ("source_port", "destination_port", "protocol", "from_zone", "to_zone", "observer")}})
        group["count"] += row.get("weight", 1)
        for name in ("source_port", "destination_port", "protocol", "from_zone", "to_zone", "observer"):
            if row.get(name) not in (None, ""):
                group[name][clean(row.get(name), 63)] += 1
    busiest = sorted(groups.items(), key=lambda entry: (-entry[1]["count"], entry[0]))[:shown]
    return [{"source": source, "destination": destination, "count": group["count"],
             **{name: (group[name].most_common(1)[0][0] if group[name] else None) for name in ("source_port", "destination_port", "protocol", "from_zone", "to_zone", "observer")}}
            for (source, destination), group in busiest]
