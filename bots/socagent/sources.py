"""socagent's data sources and how their results are merged. Every source is one gatherer with the same shape:

    gather(item, at, since, leads) -> {values, rows, summary, signals, calls, leads?}

History sources (`ssdf`, `collector`) say what happened, how many and when; they run first and hand on `leads` (the
busiest pairs, the firewalls involved, the rules seen). Live-state and context sources (`junos`, `sdc`) follow those
leads. SOCAGENT_SOURCES picks which run (default `ssdf`, the behaviour before sources existed).

Merging keeps the judge and the checks unchanged: each source's summary goes under a `SOURCE <name>` header with its own
character budget, so a noisy source cannot crowd out the others; identity values are unioned; signals merge so the
rules floor only gets stricter (the highest count, any "still stale", any "firing now"). A source that fails is written
into the summary as not available, and the item is "could not run" only when every source failed. A source that cannot
tell something leaves that signal out rather than reporting zero."""

import json
import os
from pathlib import Path

KNOWN = ("ssdf", "collector", "junos", "sdc")
HISTORY = ("ssdf", "collector")  # run first: the others follow their leads
BUDGET = {"ssdf": 3000, "collector": 3000, "junos": 1500, "sdc": 1500}  # characters per source when more than one runs
FIREWALL_MAP = os.environ.get("SOCAGENT_FIREWALL_MAP", "")  # optional JSON file: {name: {collector: .., junos: .., sdc: ..}}


def selected(value: str | None = None) -> list[str]:
    """The sources to run, in a fixed order (history first), from SOCAGENT_SOURCES (comma-separated). An unknown name
    raises ValueError: a typo must not silently drop a source. Empty means `ssdf`."""
    names = [name.strip().lower() for name in (value if value is not None else os.environ.get("SOCAGENT_SOURCES", "ssdf")).split(",") if name.strip()]
    unknown = sorted(set(names) - set(KNOWN))
    if unknown:
        raise ValueError(f"unknown socagent source(s): {', '.join(unknown)} (known: {', '.join(KNOWN)})")
    return [name for name in KNOWN if name in names] or ["ssdf"]


def load_map(path: str = "") -> dict:
    """The firewall-name map: one entry per firewall name as socbot or a source knows it, giving its name in each source.
    No file means every source uses the same name."""
    path = path or FIREWALL_MAP
    if not path:
        return {}
    data = json.loads(Path(path).expanduser().read_text())
    if not isinstance(data, dict) or not all(isinstance(entry, dict) for entry in data.values()):
        raise ValueError("SOCAGENT_FIREWALL_MAP is not {name: {source: name}}")
    return {str(key).lower(): {str(source): str(name) for source, name in entry.items()} for key, entry in data.items()}


def firewall_name(name: str, source: str, mapping: dict | None = None) -> str:
    """`name` (as socbot, SSDF or the collector knows it) as `source` knows it: through the map, else unchanged. The map
    is searched by key and by any of an entry's names, case-insensitively."""
    mapping = load_map() if mapping is None else mapping
    wanted = str(name).lower()
    for key, entry in mapping.items():
        if wanted == key or wanted in (value.lower() for value in entry.values()):
            return entry.get(source, name)
    return name


def merge_leads(found: list[dict]) -> dict:
    """The history sources' leads combined: pairs and rules from the first source that has any, firewalls unioned in
    order (the collector names firewalls for a deny spike, SSDF does not)."""
    leads = {"pairs": [], "firewalls": [], "rules": []}
    for entry in found:
        if not leads["pairs"]:
            leads["pairs"] = list(entry.get("pairs") or [])
        if not leads["rules"]:
            leads["rules"] = list(entry.get("rules") or [])
        for firewall in entry.get("firewalls") or []:
            if firewall and firewall != "-" and firewall not in leads["firewalls"]:
                leads["firewalls"].append(firewall)
    return leads


def merge_signals(found: list[dict]) -> dict:
    """Signals combined so the floor only gets stricter: the highest last_hour and total, any still_stale or firing_now,
    the first severity a source gave. A signal no source gave stays out."""
    merged: dict = {}
    for signals in found:
        for key in ("last_hour", "total"):
            if key in signals:
                merged[key] = max(merged.get(key, 0), signals[key])
        for key in ("still_stale", "firing_now"):
            if key in signals:
                merged[key] = merged.get(key, False) or bool(signals[key])
        if "severity" in signals and "severity" not in merged:
            merged["severity"] = signals["severity"]
    return merged


def gather_all(item: dict, at: float, since: float | None, names: list[str], gatherers: dict, header: list[str]) -> dict:
    """Run the named sources (history first, then the rest with the merged leads) and merge them into one
    {values, rows, summary, signals, calls}. With one source its result is returned as it is (the summary unchanged).
    `calls` are tagged `<source>:<tool>` when more than one source runs. Raises RuntimeError when every source failed."""
    from summary import capped  # here, not at import: summary imports grading, which test loaders swap

    if len(names) == 1:
        return gatherers[names[0]](item, at, since, {})
    results, failures, history_leads = {}, {}, []
    for name in names:
        leads = {} if name in HISTORY else merge_leads(history_leads)
        try:
            results[name] = gatherers[name](item, at, since, leads)
        except Exception as exc:
            failures[name] = f"{type(exc).__name__}: {str(exc)[:150]}"
            continue
        if name in HISTORY and results[name].get("leads"):
            history_leads.append(results[name]["leads"])
    if not results:
        raise RuntimeError("no source answered (" + "; ".join(f"{name}: {why}" for name, why in failures.items()) + ")")
    lines = list(header)
    for name in names:
        if name in results:
            lines.append(f"SOURCE {name}")
            lines.append(capped(results[name]["summary"].splitlines(), BUDGET[name]))
        else:
            lines.append(f"SOURCE {name}: not available ({failures[name][:120]})")
    values: set = set()
    for result in results.values():
        values |= set(result["values"])
    return {"values": values, "rows": sum(result["rows"] for result in results.values()), "summary": "\n".join(lines),
            "signals": merge_signals([results[name]["signals"] for name in names if name in results]),
            "calls": [(f"{name}:{tool}", arguments) for name in names if name in results for tool, arguments in results[name]["calls"]],
            "leads": merge_leads(history_leads), "failed": sorted(failures)}
