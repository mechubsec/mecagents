"""Checks for socagent's sources beside SSDF: choosing and merging sources (budgets, tagged calls, the floor only gets
stricter, a failed source is noted), the collector gatherer and its Loki backend (sd-syslog parsing, LogQL quoting, exact
counts, line limits, firewall-quiet over 48 h, the SDC backend saying it cannot), the Junos gatherer (counter deltas,
validated values before any command, the command list and budget, a quiet firewall's reachability and log stream) and
the SDC gatherer (device state, config versions in the window). The log lines are in the format SRX08 streams (sd-syslog),
with documentation addresses. Synthetic fixtures only: nothing here calls a server.
Run: uvx --with pyyaml pytest -q tests/test_socagent_sources.py"""

import importlib.util
import io
import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "lib"))
sys.path.insert(0, str(REPO / "bots" / "socagent"))


def load(name: str, path: Path):
    """Import a socagent file as a module under its own name (other agents have a `grading` too)."""
    sys.modules.pop("grading", None)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    sys.modules.pop("grading", None)
    return module


HERE = REPO / "bots" / "socagent"
summary = load("summary", HERE / "summary.py")
sources = load("sources", HERE / "sources.py")
collector = load("collector", HERE / "collector.py")
junos = load("junos", HERE / "junos.py")
sdc = load("sdc", HERE / "sdc.py")
grading = load("soc_grading_src", HERE / "grading.py")
collect = load("soc_collect_src", HERE / "collect.py")
report = load("soc_report_src", HERE / "report.py")

AT = 1_796_400_000.0  # 2026-12-04T16:00:00Z
DENY = {"id": "2-deny-spike", "kind": "deny-spike", "summary": "300 denied", "facts": {"denied_total": 300, "previous_total": 10}}
ALERT = {"id": "1-new-high-alert", "kind": "new-high-alert", "summary": "new high alert",
         "facts": {"signature": "CUSTOM-CMD-INJECTION", "severity": "high", "observer": "srx08-ssdf", "count": 2}}
QUIET = {"id": "3-firewall-quiet", "kind": "firewall-quiet", "summary": "quiet", "facts": {"firewall": "SRX07", "hours_since": 5, "last_event": "x"}}


def deny_line(stamp="2026-12-04T15:55:53.302Z", host="SRX08", src="192.0.2.44", dst="198.51.100.7", port="443", policy="QUARANTINE-UB04"):
    return (f'<14>1 {stamp} {host} RT_FLOW - RT_FLOW_SESSION_DENY [junos@2636.1.1.1.2.129 source-address="{src}" source-port="49246" '
            f'destination-address="{dst}" destination-port="{port}" connection-tag="0" service-name="junos-https" protocol-id="6" '
            f'icmp-type="0" policy-name="{policy}" source-zone-name="Web_zone" destination-zone-name="Internet_zone" application="UNKNOWN" '
            f'reason="Denied by policy" session-id="77309548232"]')


def idp_line(stamp="2026-12-04T15:20:25.037Z", attack="CUSTOM-CMD-INJECTION", repeat="2", severity="HIGH"):
    return (f'<14>1 {stamp} SRX08 RT_IDP - IDP_ATTACK_LOG_EVENT [junos@2636.1.1.1.2.129 epoch-time="1796394021" message-type="SIG" '
            f'source-address="203.0.113.100" source-port="36038" destination-address="192.0.2.44" destination-port="8082" protocol-name="TCP" '
            f'rule-name="BLOCK-CMDI" rulebase-name="IPS" policy-name="PROTECT-DVWA" repeat-count="{repeat}" action="CLOSE" '
            f'threat-severity="{severity}" attack-name="{attack}" source-zone-name="untrust" destination-zone-name="Web_zone" '
            f'security-policy-name="pre-id-default-policy-logical-system-00"]')


class FakeStore:
    """A collector backend stub: canned answers per operation, every call recorded."""

    def __init__(self, counts=None, lines=None, series=None):
        self.counts, self.raw, self.series, self.calls = counts or [{}, {}], lines or [], series or {}, []

    def count(self, filters, firewall, end, seconds):
        self.calls.append(("count", filters, firewall, seconds))
        return self.counts[0] if seconds != 3600 else self.counts[1]

    def lines(self, filters, firewall, start, end, limit):
        self.calls.append(("lines", filters, firewall, limit))
        return self.raw[:limit]

    def rate(self, start, end, step):
        self.calls.append(("rate", step))
        return self.series


# --- choosing and merging sources ------------------------------------------------------------------------

def test_sources_are_ordered_history_first_and_a_typo_is_refused():
    assert sources.selected("") == ["ssdf"] and sources.selected("sdc, junos,collector") == ["collector", "junos", "sdc"]
    with pytest.raises(ValueError, match="colector"):
        sources.selected("colector,junos")


def test_firewall_names_map_per_source_case_insensitively():
    mapping = {"srx08-ssdf": {"collector": "SRX08", "junos": "srx08.lab", "sdc": "SRX08-SDC"}}
    assert sources.firewall_name("SRX08-ssdf", "junos", mapping) == "srx08.lab"
    assert sources.firewall_name("srx08", "sdc", mapping) == "SRX08-SDC"  # found by another source's name
    assert sources.firewall_name("fw9", "junos", mapping) == "fw9"


def test_merged_signals_only_get_stricter_and_missing_ones_stay_out():
    merged = sources.merge_signals([{"last_hour": 0, "total": 5, "severity": "high"}, {"last_hour": 3, "still_stale": False}, {"firing_now": True, "severity": "low"}, {}])
    assert merged == {"last_hour": 3, "total": 5, "severity": "high", "still_stale": False, "firing_now": True}
    assert "last_hour" not in sources.merge_signals([{"still_stale": True}])


def result(summary_text, values=(), signals=None, calls=(), leads=None):
    return {"values": set(values), "rows": 2, "summary": summary_text, "signals": signals or {}, "calls": list(calls), **({"leads": leads} if leads else {})}


def test_one_source_is_returned_as_it_is():
    single = result("ITEM x", calls=[("recent_alerts", {})])
    assert sources.gather_all(DENY, AT, None, ["ssdf"], {"ssdf": lambda *args: single}, ["H"]) is single


def test_several_sources_are_merged_under_headers_with_budgets_and_leads_passed_on():
    seen_leads = {}
    gatherers = {
        "collector": lambda item, at, since, leads: result("C\n" + "x" * 5000, {"srx08"}, {"last_hour": 4}, [("count", {})], {"pairs": [{"source": "192.0.2.1"}], "firewalls": ["SRX08"], "rules": ["R1"]}),
        "junos": lambda item, at, since, leads: seen_leads.update(leads) or result("J", {"r1"}, {"firing_now": True}, [("execute_junos_command", {})]),
        "sdc": lambda item, at, since, leads: (_ for _ in ()).throw(RuntimeError("tenant down")),
    }
    data = sources.gather_all(DENY, AT, None, ["collector", "junos", "sdc"], gatherers, ["ITEM 2", "WINDOW w"])
    assert seen_leads["firewalls"] == ["SRX08"] and seen_leads["rules"] == ["R1"]
    text = data["summary"]
    assert text.startswith("ITEM 2\nWINDOW w\nSOURCE collector\nC") and "more in the data than shown" in text and "SOURCE junos\nJ" in text
    assert "SOURCE sdc: not available (RuntimeError: tenant down)" in text and len(text) < 3000 + 1500 + 400
    assert data["values"] == {"srx08", "r1"} and data["signals"] == {"last_hour": 4, "firing_now": True} and data["failed"] == ["sdc"]
    assert data["calls"] == [("collector:count", {}), ("junos:execute_junos_command", {})] and data["rows"] == 4


def test_every_source_failing_is_could_not_run():
    boom = lambda *args: (_ for _ in ()).throw(RuntimeError("down"))
    with pytest.raises(RuntimeError, match="no source answered"):
        sources.gather_all(DENY, AT, None, ["collector", "sdc"], {"collector": boom, "sdc": boom}, [])


# --- collector: sd-syslog and the Loki backend -----------------------------------------------------------

def test_sd_syslog_lines_become_rows_and_other_lines_do_not():
    row = collector.parse_line(deny_line())
    assert row["timestamp"] == "2026-12-04T15:55:53.302Z" and row["observer"] == "SRX08" and row["event"] == "RT_FLOW_SESSION_DENY"
    assert (row["source_ip"], row["destination_ip"], row["destination_port"], row["protocol"]) == ("192.0.2.44", "198.51.100.7", "443", "6")
    assert (row["rule_name"], row["from_zone"], row["to_zone"], row["weight"]) == ("QUARANTINE-UB04", "Web_zone", "Internet_zone", 1)
    idp = collector.parse_line(idp_line())
    assert (idp["signature"], idp["severity"], idp["idp_policy"], idp["idp_rule"], idp["action"], idp["weight"]) == ("CUSTOM-CMD-INJECTION", "high", "PROTECT-DVWA", "BLOCK-CMDI", "CLOSE", 3)
    assert collector.parse_line("Dec  4 15:55:53 SRX08 RT_FLOW: RT_FLOW_SESSION_DENY: session denied 192.0.2.44/1->198.51.100.7/443") is None


def test_logql_strings_are_quoted_and_the_selector_narrowed_by_label():
    assert collector.logql_string('a"b\\c\nd') == '"a\\"b\\\\cd"'
    store = collector.LokiBackend(url="http://loki:3100", selector='{job="srx"}', label="host", token="")
    assert store.selector_with(["IDP_ATTACK_LOG_EVENT", 'attack-name="X"'], 'SRX"08') == '{job="srx", host="SRX\\"08"} |= "IDP_ATTACK_LOG_EVENT" |= "attack-name=\\"X\\""'
    with pytest.raises(ValueError):
        collector.LokiBackend(selector='job="srx"', token="")
    with pytest.raises(ValueError):
        collector.LokiBackend(label="host) or vector(1", token="")


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_loki_backend_asks_only_query_endpoints_with_tenant_and_token():
    sent = []

    def opener(request, timeout):
        sent.append(request)
        if "query_range" in request.full_url and "step" not in request.full_url:
            return Response(json.dumps({"status": "success", "data": {"result": [{"stream": {}, "values": [["2", deny_line()], ["1", deny_line(stamp="2026-12-04T15:00:00Z")]]}]}}).encode())
        if "query_range" in request.full_url:
            return Response(json.dumps({"status": "success", "data": {"result": [{"metric": {"host": "SRX08"}, "values": [[1, "4"], [2, "0"]]}]}}).encode())
        return Response(json.dumps({"status": "success", "data": {"result": [{"metric": {"host": "SRX08"}, "value": [1, "17"]}]}}).encode())

    store = collector.LokiBackend(url="http://loki:3100/", tenant="fake", token="t0k", opener=opener)
    assert store.count(["RT_FLOW_SESSION_DENY"], None, AT, 86400) == {"SRX08": 17}
    assert store.lines(["RT_FLOW_SESSION_DENY"], None, AT - 86400, AT, 2)[0] == deny_line()
    assert store.rate(AT - 7200, AT, 3600) == {"SRX08": [(1.0, 4), (2.0, 0)]}
    assert all(request.get_method() == "GET" and "/loki/api/v1/query" in request.full_url for request in sent)
    assert sent[0].get_header("X-scope-orgid") == "fake" and sent[0].get_header("Authorization") == "Bearer t0k"
    assert "count_over_time" in sent[0].full_url and "direction=backward" in sent[1].full_url


def test_collector_deny_spike_has_exact_totals_entities_and_leads():
    store = FakeStore(counts=[{"SRX08": 250, "SRX03": 50}, {"SRX08": 7}],
                      lines=[deny_line(stamp=f"2026-12-04T15:{minute:02d}:00Z") for minute in range(1, 11)] + [deny_line(src="192.0.2.9", stamp="2026-12-04T10:00:00Z"), "not syslog"])
    data = collector.gather(DENY, AT, AT - 86400, {}, store=store)
    text = data["summary"]
    assert "TOTAL denied_flows=300 last_hour=7 (exact counts) per_firewall=SRX08:250,SRX03:50" in text
    assert "1 lines not in sd-syslog format, not tallied" in text and "SRC 192.0.2.44 flows=10 last_hour=10" in text
    assert "rules=QUARANTINE-UB04" in text and "ZONE Web_zone>Internet_zone flows=11" in text
    assert data["signals"] == {"last_hour": 7, "total": 300}
    assert data["leads"]["firewalls"] == ["SRX08", "SRX03"] and data["leads"]["rules"] == ["QUARANTINE-UB04"]
    pair = data["leads"]["pairs"][0]
    assert (pair["source"], pair["destination"], pair["destination_port"], pair["protocol"], pair["from_zone"], pair["observer"]) == ("192.0.2.44", "198.51.100.7", "443", "6", "Web_zone", "SRX08")
    assert {"192.0.2.44", "198.51.100.7", "quarantine-ub04", "srx08", "srx03"} <= data["values"]
    assert [call[0] for call in store.calls] == ["count", "count", "lines"] and len(data["calls"]) == 3


def test_collector_says_when_the_line_limit_makes_entity_counts_a_floor(monkeypatch):
    monkeypatch.setitem(collector.LINE_LIMIT, "deny-spike", 3)
    data = collector.gather(DENY, AT, None, {}, store=FakeStore(counts=[{"SRX08": 900}, {}], lines=[deny_line()] * 5))
    assert "line limit reached: entity counts below are a floor, totals above are exact" in data["summary"]


def test_collector_alert_maps_the_observer_filters_the_signature_and_takes_severity():
    store = FakeStore(counts=[{"SRX08": 3}, {"SRX08": 0}], lines=[idp_line(), idp_line(attack="CUSTOM-CMD-INJECTION-2"), idp_line(repeat="0", severity="CRITICAL")])
    data = collector.gather(ALERT, AT, None, {}, store=store, mapping={"srx08-ssdf": {"collector": "SRX08"}})
    assert store.calls[0][1] == ["IDP_ATTACK_LOG_EVENT", 'attack-name="CUSTOM-CMD-INJECTION"'] and store.calls[0][2] == "SRX08"
    assert data["rows"] == 2 and "SRC 203.0.113.100 attacks=4" in data["summary"]  # repeat-count 2 + 1, and 0 + 1
    assert data["signals"]["severity"] in ("high", "critical") and data["signals"]["last_hour"] == 0
    assert "idp_policies=PROTECT-DVWA" in data["summary"] and {"custom-cmd-injection", "protect-dvwa", "block-cmdi"} <= data["values"]


def test_collector_quiet_firewall_still_stale_and_alone_or_not():
    hours = [(AT - 3600 * n, 0 if n < 5 else 40) for n in range(48, -1, -1)]
    store = FakeStore(series={"SRX07": hours, "SRX08": [(AT, 12)], "SRX03": [(AT, 0)]})
    data = collector.gather(QUIET, AT, None, {}, store=store, now=AT)
    assert data["signals"] == {"still_stale": True} and "FIREWALL SRX07 last_hour_lines=0" in data["summary"]
    assert "FLEET firewalls_logging_last_hour=1 other_silent=SRX03" in data["summary"]
    back = collector.gather(QUIET, AT, None, {}, store=FakeStore(series={"SRX07": [(AT, 9)]}), now=AT)
    assert back["signals"] == {"still_stale": False}
    gone = collector.gather(QUIET, AT, None, {}, store=FakeStore(series={}), now=AT)
    assert gone["signals"] == {"still_stale": True} and "no lines at all in the last 48 h" in gone["summary"]


def test_the_sdc_collector_backend_says_it_cannot_and_the_source_is_not_available():
    with pytest.raises(collector.NotAvailable, match="no log or event query endpoint"):
        collector.gather(DENY, AT, None, {}, store=collector.SdcBackend())
    with pytest.raises(ValueError):
        collector.backend("splunk")
    data = sources.gather_all(DENY, AT, None, ["collector", "junos"], {
        "collector": lambda item, at, since, leads: collector.gather(item, at, since, leads, store=collector.SdcBackend()),
        "junos": lambda item, at, since, leads: result("J")}, [])
    assert "SOURCE collector: not available (NotAvailable: SDC's public API" in data["summary"]


# --- Junos: live state only ------------------------------------------------------------------------------

HITCOUNT = """
Logical system: root-logical-system
Index   From zone        To zone           Name           Policy count  Action
1       all-zone         all-zone          default-policy 0             Deny
14      Web_zone         untrust           QUARANTINE-UB04 {q}           Deny
25      Web_zone         Internet_zone     WEB-TO-INTERNET 6781         Permit
27      Web_zone         Internet_zone     QUARANTINE-UB04 {q2}          Deny

Number of policy: 4
"""
MATCH = "\nPolicy: QUARANTINE-UB04, action-type: deny, services-offload:not-configured , State: enabled, Index: 6\n0\n  Policy Type: Configured\n"
LOGCONFIG = """
utc-timestamp;
mode stream;
format sd-syslog;
source-address 192.0.2.254;
stream sd-cloud-logs {
    format sd-syslog;
    category all;
    host {
        srx.sdcloud.example.net;
        port 6514;
    }
}
stream SOC-DASH {
    host {
        192.0.2.10;
        port 514;
    }
}
"""
UPTIME = "\nCurrent time: 2026-12-08 02:30:38 UTC\nSystem booted: 2026-12-06 14:36:59 UTC (1d 11:53 ago)\nLast configured: 2026-12-04 15:38:55 UTC (3d 10:51 ago) by root\n"


def fake_junos(sent, replies):
    """A call(tool, arguments) stub: replies is a list consumed in order (an Exception is raised)."""
    queue = list(replies)

    def call(tool, arguments):
        sent.append((tool, arguments))
        reply = queue.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply
    return call


LEADS = {"firewalls": ["SRX08"], "rules": ["QUARANTINE-UB04"],
         "pairs": [{"source": "192.0.2.44", "destination": "198.51.100.7", "source_port": "49246", "destination_port": "443", "protocol": "6", "from_zone": "Web_zone", "to_zone": "Internet_zone"}]}


def test_parsers_read_the_real_output_shapes():
    counts = junos.hit_counts(HITCOUNT.format(q=5, q2=9))
    assert counts["Web_zone>untrust:QUARANTINE-UB04"] == {"policy": "QUARANTINE-UB04", "count": 5, "action": "deny"} and len(counts) == 4
    assert junos.attack_counts("IDP attack statistics:\n\n  Attack name                  #Hits\n  CUSTOM-CMD-INJECTION          12\n") == {"CUSTOM-CMD-INJECTION": 12}
    assert junos.attack_counts("") == {}
    assert junos.log_config(LOGCONFIG) == {"mode": "stream", "format": "sd-syslog", "streams": [
        {"name": "sd-cloud-logs", "host": "srx.sdcloud.example.net", "format": "sd-syslog"}, {"name": "SOC-DASH", "host": "192.0.2.10", "format": None}]}
    assert junos.uptime(UPTIME) == {"booted": "2026-12-06 14:36:59 UTC (1d 11:53 ago)", "configured": "2026-12-04 15:38:55 UTC (3d 10:51 ago) by root"}


def test_junos_deny_spike_reads_the_counters_twice_and_checks_the_busiest_pair():
    sent, slept = [], []
    call = fake_junos(sent, [HITCOUNT.format(q=5, q2=9), HITCOUNT.format(q=5, q2=14), "\nTotal sessions: 0\n", MATCH])
    data = junos.gather(DENY, AT, None, LEADS, call=call, sleep=slept.append)
    commands = [arguments.get("command") for _, arguments in sent]
    assert commands[:2] == ["show security policies hit-count"] * 2 and slept == [junos.DELTA_SECONDS]
    assert commands[2] == "show security flow session source-prefix 192.0.2.44 destination-prefix 198.51.100.7"
    assert commands[3] == ("show security match-policies from-zone Web_zone to-zone Internet_zone source-ip 192.0.2.44 destination-ip 198.51.100.7"
                           " source-port 49246 destination-port 443 protocol 6")
    assert all(arguments["router_name"] == "SRX08" and arguments["timeout"] == junos.COMMAND_TIMEOUT for _, arguments in sent)
    text = data["summary"]
    assert "Web_zone>Internet_zone:QUARANTINE-UB04 +5 (total 14, deny)" in text and "live_now=0" in text
    assert "policy=QUARANTINE-UB04 action=deny (matches now)" in text and data["signals"] == {"firing_now": True}
    assert {"srx08", "quarantine-ub04"} <= data["values"] and not any("|" in command for command in commands)


def test_junos_values_are_validated_before_any_command_is_built():
    sent = []
    nasty = {**LEADS, "pairs": [{"source": "192.0.2.1; request system reboot", "destination": "198.51.100.7"},
                                {"source": "192.0.2.2", "destination": "198.51.100.7", "from_zone": "Web zone", "to_zone": "x", "source_port": "1", "destination_port": "2", "protocol": "6"}]}
    data = junos.gather(DENY, AT, None, nasty, call=fake_junos(sent, [HITCOUNT.format(q=1, q2=1)] * 2 + ["Total sessions: 3"]), sleep=lambda s: None)
    assert "not plain addresses, skipped" in data["summary"] and "zones, ports or protocol not known, not asked" in data["summary"]
    assert not any("reboot" in arguments.get("command", "") for _, arguments in sent) and data["signals"] == {"firing_now": False}
    bad = junos.gather(DENY, AT, None, {"firewalls": ["SRX08; show"], "pairs": [], "rules": []}, call=fake_junos(sent, []), sleep=lambda s: None)
    assert "not a usable device name" in bad["summary"] and bad["calls"] == []


def test_junos_stops_at_the_pair_limit_and_the_command_budget(monkeypatch):
    many = {"firewalls": ["SRX08", "SRX03", "SRX07"], "rules": [], "pairs": [{"source": f"192.0.2.{n}", "destination": "198.51.100.7"} for n in range(9)]}
    data = junos.gather(DENY, AT, None, many, call=fake_junos([], [HITCOUNT.format(q=0, q2=0)] * 4 + ["Total sessions: 1"] * 20), sleep=lambda s: None)
    assert len(data["calls"]) == 4 + junos.MAX_PAIRS <= junos.MAX_COMMANDS
    monkeypatch.setattr(junos, "MAX_COMMANDS", 5)
    capped = junos.gather(DENY, AT, None, many, call=fake_junos([], [HITCOUNT.format(q=0, q2=0)] * 4 + ["Total sessions: 1"] * 20), sleep=lambda s: None)
    assert len(capped["calls"]) == 5 and "command budget (5) reached" in capped["summary"]


def test_junos_refuses_a_command_off_its_list(monkeypatch):
    monkeypatch.setattr(junos, "COMMAND_PREFIXES", ("show system uptime",))
    sent = []
    data = junos.gather(DENY, AT, None, {**LEADS, "pairs": []}, call=fake_junos(sent, []), sleep=lambda s: None)
    assert sent == [] and "command not on the gatherer's list: show security policies hit-count" in data["summary"]


def test_junos_alert_counter_rising_sets_firing_now_and_a_cleared_table_does_not():
    table = "  Attack name   #Hits\n  CUSTOM-CMD-INJECTION   {n}\n"
    sent = []
    data = junos.gather(ALERT, AT, None, {"pairs": []}, call=fake_junos(sent, [table.format(n=10), table.format(n=13)]), sleep=lambda s: None,
                        mapping={"srx08-ssdf": {"junos": "SRX08"}})
    assert sent[0][1]["router_name"] == "SRX08" and "hits=13 change_over_60s=+3" in data["summary"] and data["signals"] == {"firing_now": True}
    cleared = junos.gather(ALERT, AT, None, {"pairs": []}, call=fake_junos([], ["", ""]), sleep=lambda s: None)
    assert "not in the attack table now" in cleared["summary"] and cleared["signals"] == {}


def test_junos_quiet_firewall_unreachable_is_still_stale_and_reachable_shows_the_stream():
    down = junos.gather(QUIET, AT, None, {}, call=fake_junos([], [RuntimeError("connection refused")]), sleep=lambda s: None)
    assert down["signals"] == {"still_stale": True} and "did not answer" in down["summary"]
    facts = json.dumps({"SRX07": {"model": "SRX345", "version": "23.4R2"}})
    up = junos.gather(QUIET, AT, None, {}, call=fake_junos([], [facts, UPTIME, LOGCONFIG]), sleep=lambda s: None)
    assert up["signals"] == {} and "DEVICE SRX07 reachable model=SRX345 version=23.4R2" in up["summary"]
    assert "booted=2026-12-06 14:36:59 UTC" in up["summary"]
    assert "mode=stream format=sd-syslog streams=sd-cloud-logs->srx.sdcloud.example.net(sd-syslog),SOC-DASH->192.0.2.10(sd-syslog)" in up["summary"]


def test_junos_with_no_firewall_named_asks_nothing():
    data = junos.gather(DENY, AT, None, {"firewalls": [], "pairs": [], "rules": []}, call=fake_junos([], []))
    assert data["calls"] == [] and "named none for this deny spike" in data["summary"]


# --- SDC: context only -----------------------------------------------------------------------------------

def fake_sdc(sent, devices, versions):
    def call(tool, arguments):
        sent.append((tool, arguments))
        return {"items": devices} if tool == "list_sdc_devices" else {"items": versions}
    return call


def test_sdc_reports_device_state_and_config_versions_inside_the_window(monkeypatch):
    monkeypatch.setattr(sdc, "TENANT", "lab")
    sent = []
    # the device shape a live tenant returned (2026-12-08): a generated `name`, the hostname in system_info, states in UPPER case
    devices = [{"name": "srx17919022149111", "uuid": "u-8", "combined_state": "UP", "login_connection_state": "UP", "management_state": "MANAGED",
                "device_sync_status": "IN_SYNC", "device_config_state": "OUT_OF_BAND_CHANGED", "oob_drift": {"state": "out_of_band_changed"},
                "system_info": {"host_name": "SRX08", "os_version": "24.4R2.21"}}]
    versions = [{"version": 41, "created_at": "2026-12-04T15:50:00Z", "created_by": "admin"}, {"version": 40, "created_at": 1796000000000}, {"version": 39}]
    data = sdc.gather(DENY, AT, AT - 86400, {"firewalls": ["SRX08"]}, call=fake_sdc(sent, devices, versions))
    assert [tool for tool, _ in sent] == ["list_sdc_devices", "list_sdc_config_versions"] and sent[1][1] == {"tenant": "lab", "device_uuid": "u-8"}
    text = data["summary"]
    assert "DEVICE SRX08 sdc_state=UP login=UP management=MANAGED sync=IN_SYNC config_state=OUT_OF_BAND_CHANGED out_of_band=out_of_band_changed" in text
    assert "CONFIG SRX08 version=41 at 2026-12-04T15:50:00Z by=admin" in text and "versions_in_window=1 (1 without a readable time)" in text
    assert "last_hour" not in data["signals"] and data["values"] == {"srx08", "srx17919022149111"}


def test_sdc_versions_refused_by_the_token_are_noted_and_the_item_goes_on(monkeypatch):
    monkeypatch.setattr(sdc, "TENANT", "lab")

    def call(tool, arguments):
        if tool == "list_sdc_config_versions":
            raise RuntimeError("HTTP Error 403: Forbidden")
        return {"items": [{"name": "srx1", "uuid": "u", "combined_state": "UP", "system_info": {"host_name": "SRX07"}}]}
    data = sdc.gather(QUIET, AT, None, {}, call=call, mapping={})
    assert data["signals"] == {"still_stale": False} and "is the token scoped for list_sdc_config_versions?" in data["summary"]


def test_sdc_disconnected_device_keeps_a_quiet_firewall_stale_and_a_missing_one_is_said(monkeypatch):
    monkeypatch.setattr(sdc, "TENANT", "lab")
    data = sdc.gather(QUIET, AT, None, {}, call=fake_sdc([], [{"name": "srx07", "id": "u-7", "combined_state": "DOWN"}], []))
    assert data["signals"] == {"still_stale": True} and "sdc_state=DOWN" in data["summary"]
    missing = sdc.gather(QUIET, AT, None, {}, call=fake_sdc([], [], []))
    assert "not found in SDC" in missing["summary"] and missing["signals"] == {}


def test_sdc_without_a_tenant_does_not_run(monkeypatch):
    monkeypatch.setattr(sdc, "TENANT", "")
    with pytest.raises(RuntimeError, match="SOCAGENT_SDC_TENANT"):
        sdc.gather(QUIET, AT, None, {})


# --- the floor, investigate and the report with several sources ------------------------------------------

def test_counters_still_rising_raise_a_benign_reading():
    assert grading.rules_floor("deny-spike", {"last_hour": 0, "firing_now": True}, {"status": "supported"})[0] == "needs-human"
    assert grading.rules_floor("firewall-quiet", {"firing_now": True}, {"status": "supported"}) == ("benign", "")


def test_investigate_with_several_sources_records_them_and_the_report_counts_per_source(monkeypatch):
    monkeypatch.setattr(collect.sources, "selected", lambda: ["collector", "junos", "sdc"])
    data = {"values": {"192.0.2.44"}, "rows": 5, "summary": "ITEM 2", "signals": {"last_hour": 0, "total": 5},
            "calls": [("collector:count", {}), ("collector:lines", {}), ("junos:execute_junos_command", {})], "failed": ["sdc"]}
    monkeypatch.setattr(collect, "gather", lambda item, at, since, names: data)
    reply = json.dumps({"item": DENY["id"], "verdict": "benign", "confidence": "low", "summary": "s", "evidence": [{"fact": "f", "entities": ["192.0.2.44"]}], "next_step": "n"})
    monkeypatch.setattr(collect.agent, "run_ollama_judge", lambda body, *args: {"status": "ok", "output": reply, "tool_calls": [], "seconds": 1})
    record = collect.investigate(DENY, AT)
    assert record["sources"] == ["collector", "junos", "sdc"] and record["sources_failed"] == ["sdc"] and record["passed"] is True
    text = "\n".join(report.item_block(record))
    assert "Code gathered: collector 2, junos 1, sdc not available (3 queries), 5 matching rows; the model was offered no tools" in text


def test_every_source_failing_is_could_not_run_with_no_model(monkeypatch):
    monkeypatch.setattr(collect.sources, "selected", lambda: ["collector", "sdc"])
    monkeypatch.setattr(collect, "gather", lambda *args: (_ for _ in ()).throw(RuntimeError("no source answered (x)")))
    monkeypatch.setattr(collect.agent, "run_ollama_judge", lambda *args: pytest.fail("the model must not run"))
    record = collect.investigate(DENY, AT)
    assert record["outcome"] == "could not run" and "the sources did not answer" in record["reason"]


def test_a_quiet_hour_missing_from_the_series_is_zero_not_the_last_point_there_is():
    # Loki returns only non-empty steps: SRX07's last point is 36 h old, SRX08's two hours old (found live on the lab Loki)
    store = FakeStore(series={"SRX07": [(AT - 36 * 3600, 1)], "SRX08": [(AT - 7200, 5)], "SRX03": [(AT, 4)]})
    data = collector.gather(QUIET, AT, None, {}, store=store, now=AT)
    assert data["signals"] == {"still_stale": True} and "last_hour_lines=0" in data["summary"]
    assert "HOURLY SRX07 last 12 h, oldest first: " + ",".join(["0"] * 12) in data["summary"]
    assert "FLEET firewalls_logging_last_hour=1 other_silent=SRX08" in data["summary"]
