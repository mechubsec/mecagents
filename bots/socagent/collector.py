"""The collector gatherer: socagent's history source when the SRXs stream their security logs (stream mode, never event
mode) to a log collector. Which collector depends on the deployment, so the gatherer is split in two:

  - this gatherer decides WHAT to ask per item kind, tallies the answers into the same one-line-per-entity summary as the
    SSDF gatherer, and sets the rules floor's signals;
  - a backend (SOCAGENT_COLLECTOR) turns three fixed operations into the collector's own query language:
      count(filters, firewall, end, seconds)        exact matching lines per firewall over a range ending at `end`
      lines(filters, firewall, start, end, limit)   the newest matching lines, capped
      rate(start, end, step)                        lines per firewall per step (all lines), for firewall-quiet

Backends: `loki` (Alloy and Loki, LogQL over Loki's read-only query endpoints) and `sdc` (SDC can receive the streamed
logs, but its public API has no log query endpoint: the backend says so and the source is "not available"). Another
collector with a query API is one more backend class.

The lines should be `sd-syslog` (RFC 5424 with `junos@2636` structured data): code reads only the `key="value"` pairs and
the RFC 5424 header, never free text. A line in another format is counted but not tallied, and the summary says so.

Bounds: at most 3 queries per item, at most LINE_LIMIT lines. Values from the item are quoted by the backend, never pasted
into a query as text. Nothing here touches the firewall's control plane."""

import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sources  # noqa: E402
from summary import clean, entity_lines, iso, pairs_from, tally, top  # noqa: E402

BACKEND = os.environ.get("SOCAGENT_COLLECTOR", "loki")
URL = os.environ.get("SOCAGENT_COLLECTOR_URL", "http://127.0.0.1:3100")
LOKI_SELECTOR = os.environ.get("SOCAGENT_LOKI_SELECTOR", '{job="srx"}')  # the stream selector that holds the SRX lines
LOKI_FIREWALL_LABEL = os.environ.get("SOCAGENT_LOKI_FIREWALL_LABEL", "host")  # the label Alloy sets to the firewall's name
LOKI_TENANT = os.environ.get("SOCAGENT_LOKI_TENANT", "")  # X-Scope-OrgID, when Loki runs multi-tenant
TOKEN_ENV = "SOCAGENT_COLLECTOR_TOKEN"  # optional bearer token (a read-only one, or a proxy's that allows only query paths)
TIMEOUT = 60
LAST_HOUR = 3600
LINE_LIMIT = {"deny-spike": 3000, "new-high-alert": 1000}
QUIET_HOURS = 48
OPS = ("count", "lines", "rate")  # the only operations the gatherer asks a backend for
DENY_EVENT, ALERT_EVENT = "RT_FLOW_SESSION_DENY", "IDP_ATTACK_LOG_EVENT"
HEADER = re.compile(r"^<\d{1,3}>1 (\S+) (\S+) (\S+) \S+ (\S+) \[(\S+)(.*)\]\s*$")
PARAM = re.compile(r'([A-Za-z0-9_.-]+)="((?:[^"\\]|\\.)*)"')
LABEL = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


class NotAvailable(RuntimeError):
    """The collector cannot answer this kind of question at all (not a transient failure)."""


# --- sd-syslog lines -------------------------------------------------------------------------------------

def parse_line(line: str) -> dict | None:
    """One RFC 5424 sd-syslog line as a row in the shared field names (timestamp, observer, event, source_ip,
    destination_ip, source_port, destination_port, protocol, rule_name, from_zone, to_zone, signature, severity, action,
    idp_policy, idp_rule, weight), or None when it is not in that format. `weight` is 1 plus an IDP line's repeat-count
    (one line can stand for several attacks)."""
    match = HEADER.match(line)
    if not match:
        return None
    stamp, host, app, event, _, params = match.groups()
    fields = {key: value.replace('\\"', '"').replace("\\\\", "\\") for key, value in PARAM.findall(params)}
    repeat = fields.get("repeat-count", "0")
    return {"timestamp": stamp, "observer": host, "app": app, "event": event,
            "source_ip": fields.get("source-address"), "destination_ip": fields.get("destination-address"),
            "source_port": fields.get("source-port"), "destination_port": fields.get("destination-port"),
            "protocol": fields.get("protocol-id") or fields.get("protocol-name"),
            "rule_name": fields.get("policy-name") if event != ALERT_EVENT else fields.get("security-policy-name"),
            "from_zone": fields.get("source-zone-name"), "to_zone": fields.get("destination-zone-name"),
            "signature": fields.get("attack-name"), "severity": (fields.get("threat-severity") or "").lower() or None,
            "action": fields.get("action"), "idp_policy": fields.get("policy-name") if event == ALERT_EVENT else None,
            "idp_rule": fields.get("rule-name"), "weight": 1 + (int(repeat) if repeat.isdigit() else 0)}


# --- backends --------------------------------------------------------------------------------------------

def logql_string(value) -> str:
    """A value as a LogQL double-quoted string literal: control characters dropped, backslash and quote escaped."""
    text = re.sub(r"[\x00-\x1f\x7f]", "", str(value))
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


class LokiBackend:
    """Alloy and Loki: LogQL over Loki's read-only HTTP query API (`/loki/api/v1/query` and `/query_range` only)."""

    def __init__(self, url: str = URL, selector: str = LOKI_SELECTOR, label: str = LOKI_FIREWALL_LABEL, tenant: str = LOKI_TENANT,
                 token: str | None = None, opener=urllib.request.urlopen):
        if not (selector.startswith("{") and selector.endswith("}")) or not LABEL.match(label):
            raise ValueError("SOCAGENT_LOKI_SELECTOR must be a {...} stream selector and the firewall label a plain label name")
        self.url, self.selector, self.label, self.tenant, self.opener = url.rstrip("/"), selector, label, tenant, opener
        self.token = os.environ.get(TOKEN_ENV, "") if token is None else token

    def stream(self, firewall: str | None) -> str:
        """The selector, narrowed to one firewall's label when given."""
        if firewall is None:
            return self.selector
        inner = self.selector[1:-1].strip()
        return "{" + (inner + ", " if inner else "") + f"{self.label}={logql_string(firewall)}" + "}"

    def selector_with(self, filters: list[str], firewall: str | None) -> str:
        """Stream selector plus one `|=` line filter per fixed string."""
        return self.stream(firewall) + "".join(f" |= {logql_string(text)}" for text in filters)

    def get(self, path: str, params: dict) -> dict:
        headers = {"Accept": "application/json"}
        if self.tenant:
            headers["X-Scope-OrgID"] = self.tenant
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        request = urllib.request.Request(f"{self.url}{path}?{urllib.parse.urlencode(params)}", headers=headers, method="GET")
        with self.opener(request, timeout=TIMEOUT) as response:
            reply = json.loads(response.read().decode())
        if not isinstance(reply, dict) or reply.get("status") != "success":
            raise RuntimeError(f"Loki answered {str(reply)[:150]}")
        return reply["data"]

    def count(self, filters: list[str], firewall: str | None, end: float, seconds: int) -> dict[str, int]:
        query = f"sum by ({self.label}) (count_over_time({self.selector_with(filters, firewall)} [{int(seconds)}s]))"
        data = self.get("/loki/api/v1/query", {"query": query, "time": f"{end:.3f}"})
        return {str(entry["metric"].get(self.label, "?")): int(float(entry["value"][1])) for entry in data.get("result", [])}

    def lines(self, filters: list[str], firewall: str | None, start: float, end: float, limit: int) -> list[str]:
        data = self.get("/loki/api/v1/query_range", {"query": self.selector_with(filters, firewall), "start": str(int(start * 1e9)),
                                                     "end": str(int(end * 1e9)), "limit": str(limit), "direction": "backward"})
        found = [(int(stamp), line) for entry in data.get("result", []) for stamp, line in entry.get("values", [])]
        return [line for _, line in sorted(found, reverse=True)[:limit]]

    def rate(self, start: float, end: float, step: int) -> dict[str, list[tuple[float, int]]]:
        query = f"sum by ({self.label}) (count_over_time({self.selector} [{int(step)}s]))"
        data = self.get("/loki/api/v1/query_range", {"query": query, "start": f"{start:.3f}", "end": f"{end:.3f}", "step": str(int(step))})
        return {str(entry["metric"].get(self.label, "?")): [(float(moment), int(float(count))) for moment, count in entry.get("values", [])]
                for entry in data.get("result", [])}


class SdcBackend:
    """SDC as the collector. SDC can receive the SRXs' streamed logs, but its public OpenAPI export has no log or event
    query endpoint, so there is nothing code can ask. Every operation says so; the source shows as not available."""

    WHY = "SDC's public API has no log or event query endpoint, so socagent cannot read logs collected by SDC"

    def count(self, *args, **kwargs):
        raise NotAvailable(self.WHY)

    lines = rate = count


BACKENDS = {"loki": LokiBackend, "sdc": SdcBackend}


def backend(name: str = BACKEND):
    """The configured backend; an unknown name raises ValueError."""
    if name not in BACKENDS:
        raise ValueError(f"unknown SOCAGENT_COLLECTOR {name!r} (known: {', '.join(BACKENDS)})")
    return BACKENDS[name]()


# --- the gatherer ----------------------------------------------------------------------------------------

def gather(item: dict, at: float, since: float | None, leads: dict, store=None, now: float | None = None, mapping: dict | None = None) -> dict:
    """The collector's account of one item: {values, rows, summary, signals, calls, leads}. The window is socbot's (from
    `since`, else 24 h, to the queue's `at`); firewall-quiet looks at the 48 hours before `now`, because "still quiet"
    means now. `store` is the backend (default: the configured one)."""
    store = store or backend()
    start = at - 24 * 3600 if since is None else since
    hour_start = at - LAST_HOUR
    made: list = []

    def ask(op: str, *args):
        if op not in OPS:
            raise ValueError(f"{op} is not an operation the collector gatherer may use")
        made.append((op, {"args": [arg for arg in args if not isinstance(arg, float)]}))
        return getattr(store, op)(*args)

    kind, facts = item["kind"], item["facts"]
    lines: list[str] = [f"COLLECTOR {clean(type(store).__name__.replace('Backend', '').lower(), 20)} WINDOW {iso(start)} .. {iso(at)}"]
    if kind == "firewall-quiet":
        return quiet(item, ask, lines, made, now or time.time(), mapping)
    if kind == "deny-spike":
        filters, firewall, limit = [DENY_EVENT], None, LINE_LIMIT[kind]
    else:
        firewall = sources.firewall_name(facts.get("observer", ""), "collector", mapping)
        filters, limit = [ALERT_EVENT, f'attack-name="{facts.get("signature", "")}"'], LINE_LIMIT[kind]
    window = ask("count", filters, firewall, float(at), int(at - start))
    last_hour = ask("count", filters, firewall, float(at), LAST_HOUR)
    raw = ask("lines", filters, firewall, float(start), float(at), limit)
    rows = [row for row in (parse_line(line) for line in raw) if row is not None]
    if kind == "new-high-alert":  # the line filter is a substring match: keep exactly the signature
        rows = [row for row in rows if (row.get("signature") or "").lower() == str(facts.get("signature", "")).lower()]
    unparsed = len(raw) - sum(1 for line in raw if parse_line(line) is not None)
    total, recent = sum(window.values()), sum(last_hour.values())
    floor = len(raw) >= limit
    noun = "denied_flows" if kind == "deny-spike" else "alert_lines"
    lines.append(f"TOTAL {noun}={total} last_hour={recent} (exact counts) per_firewall=" + (",".join(f"{clean(name, 40)}:{count}" for name, count in Counter(window).most_common(5)) or "-"))
    lines.append(f"DETAIL from the newest {len(raw)} lines" + (" (line limit reached: entity counts below are a floor, totals above are exact)" if floor else "")
                 + (f"; {unparsed} lines not in sd-syslog format, not tallied" if unparsed else ""))
    if kind == "deny-spike":
        lines.append(f"SOCBOT counted {clean(facts.get('denied_total'), 12)} denies, previous run {clean(facts.get('previous_total'), 12)}")
        lines += entity_lines("SRC", "flows", tally(rows, "source_ip", hour_start, "destination_ip", ("destination_port", "rule_name")), "dsts", {"ports": "destination_port", "rules": "rule_name"})
        lines += entity_lines("DST", "flows", tally(rows, "destination_ip", hour_start, "source_ip", ("destination_port", "rule_name")), "srcs", {"ports": "destination_port", "rules": "rule_name"})
        lines += entity_lines("RULE", "flows", tally(rows, "rule_name", hour_start, "observer"), "firewalls", {})
        lines += entity_lines("ZONE", "flows", tally([{**row, "zones": f"{clean(row.get('from_zone'))}>{clean(row.get('to_zone'))}"} for row in rows], "zones", hour_start), "", {})
        signals = {"last_hour": recent, "total": total}
        firewalls = [name for name, _ in Counter(window).most_common(3)]
    else:
        severities = Counter(row["severity"] for row in rows if row.get("severity"))
        lines.append(f"ALERT signature={clean(facts.get('signature'))} observer={clean(firewall)} severity={top(severities) if severities else '-'}"
                     f" actions={top(Counter(clean(row.get('action'), 16) for row in rows))} idp_policies={top(Counter(clean(row.get('idp_policy'), 40) for row in rows))}")
        lines += entity_lines("SRC", "attacks", tally(rows, "source_ip", hour_start, "destination_ip", ("destination_port",)), "dsts", {"ports": "destination_port"})
        lines += entity_lines("DST", "attacks", tally(rows, "destination_ip", hour_start, "source_ip", ("destination_port",)), "srcs", {"ports": "destination_port"})
        lines += entity_lines("ZONE", "attacks", tally([{**row, "zones": f"{clean(row.get('from_zone'))}>{clean(row.get('to_zone'))}"} for row in rows], "zones", hour_start), "", {})
        signals = {"last_hour": recent, "total": total}
        if severities:
            signals["severity"] = severities.most_common(1)[0][0]
        firewalls = [firewall] if firewall else []
    values: set = {name.lower() for name in window} | ({firewall.lower()} if firewall else set())
    for row in rows:
        values |= {str(row[field]).lower() for field in ("source_ip", "destination_ip", "observer", "rule_name", "signature", "idp_policy", "idp_rule")
                   if row.get(field) not in (None, "", "N/A")}
    rules = [name for name, _ in Counter(row["rule_name"] for row in rows if row.get("rule_name")).most_common(3)]
    return {"values": values, "rows": len(rows), "summary": "\n".join(lines), "signals": signals, "calls": made,
            "leads": {"pairs": pairs_from(rows), "firewalls": firewalls, "rules": rules}}


def at_hour(points: list[tuple[float, int]], moment: float) -> int:
    """The count of the hourly step ending at `moment`. A rate series leaves out steps with no lines (Loki returns only
    non-empty ones), so a missing step is 0, never "the last point there is"."""
    return next((count for stamp, count in points if abs(stamp - moment) < 1800), 0)


def quiet(item: dict, ask, lines: list[str], made: list, now: float, mapping: dict | None) -> dict:
    """firewall-quiet: lines per hour from every firewall over the last QUIET_HOURS: when the quiet one stopped, whether
    it stopped at once or faded, and whether it is alone."""
    facts = item["facts"]
    firewall = sources.firewall_name(facts.get("firewall", ""), "collector", mapping)
    series = ask("rate", float(now - QUIET_HOURS * 3600), float(now), 3600)
    own = series.get(firewall, [])
    active = [moment for moment, count in own if count > 0]
    counts = [at_hour(own, now - 3600 * back) for back in range(11, -1, -1)]  # the last 12 hours, oldest first, gaps as 0
    last_hour = counts[-1]
    lines.append(f"SOCBOT saw {clean(facts.get('firewall'))} quiet for {clean(facts.get('hours_since'), 12)} h, last event {clean(facts.get('last_event'), 40)}")
    if not own:
        lines.append(f"FIREWALL {clean(firewall)}: no lines at all in the last {QUIET_HOURS} h (as of {iso(now)})")
    else:
        lines.append(f"FIREWALL {clean(firewall)} last_hour_lines={last_hour} last_line_hour={iso(active[-1]) if active else 'none'} (as of {iso(now)})")
        lines.append(f"HOURLY {clean(firewall)} last 12 h, oldest first: " + ",".join(str(count) for count in counts[-12:]))
    others = {name: at_hour(values, now) for name, values in series.items() if name != firewall}
    silent = sorted(name for name, count in others.items() if count == 0)
    lines.append(f"FLEET firewalls_logging_last_hour={sum(1 for count in others.values() if count > 0)} other_silent={','.join(clean(name, 40) for name in silent)[:300] or '-'}")
    return {"values": {firewall.lower()} | {name.lower() for name in series}, "rows": len(own), "summary": "\n".join(lines),
            "signals": {"still_stale": last_hour == 0}, "calls": made, "leads": {"pairs": [], "firewalls": [firewall], "rules": []}}
