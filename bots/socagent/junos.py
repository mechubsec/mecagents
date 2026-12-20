"""The Junos gatherer: what is true on the firewall RIGHT NOW, read cheaply through a Junos MCP server (rustjunosmcp or
JMCP) with a read-only token. It never reads security logs from the box (the SRXs stream them; event mode is ruled out
because local logging loads the control plane) and never dumps the session table. Every command is a counter read or is
filtered to one address pair:

  deny-spike      show security policies hit-count (twice, DELTA_SECONDS apart: is the denying policy matching now?),
                  then for the busiest pairs: live sessions between them, and which policy matches them now
  new-high-alert  show security idp attack table (twice: is the signature still firing?), and the matching policy
  firewall-quiet  device facts (reachable at all?), uptime (did it reboot?), and the `security log` config (is the
                  stream still configured, to which hosts, in which format?)

At most MAX_COMMANDS per item, on at most MAX_FIREWALLS firewalls. Every command is built here from a fixed template, and
every value put into one is validated first (an address must parse, a zone or policy name must be a plain Junos name,
ports and protocol must be numbers); a value that is not is skipped and the summary says so. Commands must also start
with one of COMMAND_PREFIXES, checked again just before sending, and the server's own allowlist should list the same
prefixes with no pipes. The replies are text: code reads only the numbers and names it expects."""

import ipaddress
import json
import os
import re
import ssl
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import sources  # noqa: E402
from summary import clean  # noqa: E402

JUNOS_MCP = os.environ.get("SOCAGENT_JUNOS_MCP", "junos-socagent")  # entry in the Hermes config with a read-only token
DELTA_SECONDS = int(os.environ.get("SOCAGENT_JUNOS_DELTA_SECONDS", "60"))  # between the two counter reads
COMMAND_TIMEOUT = 60
MAX_COMMANDS, MAX_FIREWALLS, MAX_PAIRS = 8, 3, 3
TOOLS = ("execute_junos_command", "gather_device_facts")
COMMAND_PREFIXES = ("show security policies hit-count", "show security flow session source-prefix ", "show security match-policies ",
                    "show security idp attack table", "show system uptime", "show configuration security log")
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-/:]{0,62}$")
HIT_ROW = re.compile(r"^\s*\d+\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s+(\S+)\s*$")
ATTACK_ROW = re.compile(r"^\s*(\S+)\s+(\d+)\s*$")
MATCH = re.compile(r"Policy:\s*([^,\s]+),\s*action-type:\s*([A-Za-z-]+)")
SESSIONS = re.compile(r"(?:Total sessions|Count):\s*(\d+)")


class Budget(Exception):
    """MAX_COMMANDS reached: the rest of the item's commands are skipped."""


# --- the text MCP call -----------------------------------------------------------------------------------

def mcp_call_text(server_name: str, calls: list[tuple[str, dict]]) -> list[str]:
    """Like mecbots' mcp_call_tools, but returns each call's text as it is: Junos MCP servers answer CLI text, not JSON.
    One MCP session for all the calls; a tool error raises RuntimeError with the server's message."""
    from mcp import mcp_endpoint  # mecbots' lib: the Hermes config entry and token

    url, auth = mcp_endpoint(server_name)
    headers = {**auth, "Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    session: dict = {"id": None, "next": 0}

    def rpc(method: str, params: dict | None = None, notify: bool = False):
        body: dict = {"jsonrpc": "2.0", "method": method, **({"params": params} if params is not None else {})}
        if not notify:
            session["next"] += 1
            body["id"] = session["next"]
        sent = {**headers, **({"Mcp-Session-Id": session["id"]} if session["id"] else {})}
        with urllib.request.urlopen(urllib.request.Request(url, json.dumps(body).encode(), sent, method="POST"), timeout=COMMAND_TIMEOUT + 30,
                                    context=ssl.create_default_context()) as response:
            session["id"] = response.headers.get("Mcp-Session-Id") or session["id"]
            raw = response.read().decode()
        if notify or not raw.strip():
            return None
        if raw.lstrip().startswith("{"):
            return json.loads(raw)
        return json.loads([line[5:].strip() for line in raw.splitlines() if line.startswith("data:")][-1])

    try:
        rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "socagent", "version": "1"}})
        rpc("notifications/initialized", notify=True)
        texts = []
        for tool, arguments in calls:
            reply = rpc("tools/call", {"name": tool, "arguments": arguments})
            result = reply.get("result") or {}
            text = "".join(part.get("text", "") for part in result.get("content") or [] if isinstance(part, dict))
            if "error" in reply or result.get("isError"):
                raise RuntimeError(f"{tool}: {str(reply.get('error', {}).get('message') or text)[:200]}")
            texts.append(text)
        return texts
    finally:
        if session["id"]:
            try:
                urllib.request.urlopen(urllib.request.Request(url, headers={**auth, "Mcp-Session-Id": session["id"]}, method="DELETE"),
                                       timeout=10, context=ssl.create_default_context()).close()
            except Exception:
                pass


# --- validated values and parsers ------------------------------------------------------------------------

def address(value) -> str | None:
    """A single IP address as text, or None."""
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def name(value) -> str | None:
    """A plain Junos name (zone, policy, device), or None."""
    text = str(value or "").strip()
    return text if NAME.match(text) else None


def number(value, high: int) -> int | None:
    """An integer in 0..high, or None."""
    text = str(value or "").strip()
    return int(text) if text.isdigit() and int(text) <= high else None


def hit_counts(text: str) -> dict[str, dict]:
    """`show security policies hit-count` as {"<from>><to>:<policy>": {count, action}}."""
    found = {}
    for line in text.splitlines():
        match = HIT_ROW.match(line)
        if match and match.group(4).isdigit():
            source, destination, policy, count, action = match.groups()
            found[f"{source}>{destination}:{policy}"] = {"policy": policy, "count": int(count), "action": action.lower()}
    return found


def attack_counts(text: str) -> dict[str, int]:
    """`show security idp attack table` as {attack name: hits} (empty when nothing is in the table)."""
    return {match.group(1): int(match.group(2)) for line in text.splitlines() if (match := ATTACK_ROW.match(line)) and not match.group(1).startswith("#")}


def uptime(text: str) -> dict:
    """`show system uptime`: when it booted and when it was last configured (as printed), or {}."""
    found = {}
    for label, key in (("System booted:", "booted"), ("Last configured:", "configured")):
        line = next((line for line in text.splitlines() if line.strip().startswith(label)), "")
        if line:
            found[key] = line.split(":", 1)[1].strip()
    return found


def log_config(text: str) -> dict:
    """`show configuration security log`: the global mode and format, and each stream's name, format and host."""
    mode = re.search(r"^\s*mode\s+(\S+);", text, re.M)
    fmt = re.search(r"^format\s+(\S+);", text, re.M)
    streams = []
    for match in re.finditer(r"stream\s+(\S+)\s*\{(.*?)\n\}", text, re.S):
        body = match.group(2)
        host = re.search(r"host\s*\{\s*([^;\s]+);", body)
        stream_fmt = re.search(r"format\s+(\S+);", body)
        streams.append({"name": match.group(1), "host": host.group(1) if host else None, "format": stream_fmt.group(1) if stream_fmt else None})
    return {"mode": mode.group(1) if mode else None, "format": fmt.group(1) if fmt else None, "streams": streams}


# --- the gatherer ----------------------------------------------------------------------------------------

def gather(item: dict, at: float, since: float | None, leads: dict, call=None, sleep=time.sleep, mapping: dict | None = None) -> dict:
    """Live state for one item, following the history sources' `leads`: {values, rows, summary, signals, calls}.
    `call(tool, arguments)` returns one reply's text (default: the Junos MCP server). A command that fails is noted and
    the item goes on; the source fails only when no command answered."""
    call = call or (lambda tool, arguments: mcp_call_text(JUNOS_MCP, [(tool, arguments)])[0])
    made: list = []
    answered = [0]

    def run(tool: str, arguments: dict) -> str:
        if tool not in TOOLS:
            raise ValueError(f"{tool} is not a tool the Junos gatherer may call")
        command = arguments.get("command", "")
        if tool == "execute_junos_command" and (not command.startswith(COMMAND_PREFIXES) or "|" in command or "\n" in command):
            raise ValueError(f"command not on the gatherer's list: {command[:60]}")
        if len(made) >= MAX_COMMANDS:
            raise Budget()
        made.append((tool, arguments))
        text = call(tool, {**arguments, "timeout": COMMAND_TIMEOUT})
        answered[0] += 1
        return text if isinstance(text, str) else json.dumps(text)

    def command(device: str, text: str) -> str:
        return run("execute_junos_command", {"router_name": device, "command": text})

    kind, facts = item["kind"], item["facts"]
    lines, signals, values = [], {}, set()
    if kind == "firewall-quiet":
        firewalls = [facts.get("firewall", "")]
    elif kind == "new-high-alert":
        firewalls = [facts.get("observer", "")]
    else:
        firewalls = list(leads.get("firewalls") or [])
    devices = []
    for firewall in firewalls[:MAX_FIREWALLS]:
        device = name(sources.firewall_name(firewall, "junos", mapping))
        if device:
            devices.append(device)
        else:
            lines.append(f"JUNOS {clean(firewall, 40)}: not a usable device name, skipped")
    if not devices:
        lines.append("JUNOS no firewall to ask: " + ("the history sources named none for this deny spike" if kind == "deny-spike" else "none in the item"))
        return {"values": set(), "rows": 0, "summary": "\n".join(lines), "signals": {}, "calls": made}
    try:
        if kind == "deny-spike":
            signals = deny_spike(devices, leads, command, sleep, lines, values)
        elif kind == "new-high-alert":
            signals = alert(devices[0], facts, leads, command, sleep, lines, values)
        else:
            signals = quiet(devices[0], run, command, lines, values)
    except Budget:
        lines.append(f"JUNOS command budget ({MAX_COMMANDS}) reached: the rest was not asked")
    if not answered[0] and made and kind != "firewall-quiet":  # for a quiet firewall, "it does not answer" is the finding
        raise RuntimeError("no Junos command answered: " + " | ".join(line for line in lines if "not available" in line)[:200])
    return {"values": values, "rows": 0, "summary": "\n".join(lines), "signals": signals, "calls": made}


def attempt(lines: list, label: str, action):
    """action() or None, with a not-available line on failure (a Budget stop passes through)."""
    try:
        return action()
    except Budget:
        raise
    except Exception as exc:
        lines.append(f"{label}: not available ({type(exc).__name__}: {clean(str(exc), 100)})")
        return None


def pair_lines(device: str, pairs: list, command, lines: list, values: set) -> None:
    """Live sessions and the matching policy, now, for the busiest pairs (each value validated first)."""
    for pair in pairs[:MAX_PAIRS]:
        source, destination = address(pair.get("source")), address(pair.get("destination"))
        if not source or not destination:
            lines.append(f"PAIR {clean(pair.get('source'), 40)} -> {clean(pair.get('destination'), 40)}: not plain addresses, skipped")
            continue
        text = attempt(lines, f"SESSIONS {device} {source} -> {destination}",
                       lambda: command(device, f"show security flow session source-prefix {source} destination-prefix {destination}"))
        if text is not None:
            match = SESSIONS.search(text)
            lines.append(f"SESSIONS {device} {source} -> {destination} live_now={match.group(1) if match else '?'}")
        zones = (name(pair.get("from_zone")), name(pair.get("to_zone")))
        ports = (number(pair.get("source_port"), 65535), number(pair.get("destination_port"), 65535))
        protocol = number(pair.get("protocol"), 255)
        if None in zones or None in ports or protocol is None:
            lines.append(f"MATCH {device} {source} -> {destination}: zones, ports or protocol not known, not asked")
            continue
        text = attempt(lines, f"MATCH {device} {source} -> {destination}", lambda: command(
            device, f"show security match-policies from-zone {zones[0]} to-zone {zones[1]} source-ip {source} destination-ip {destination}"
                    f" source-port {ports[0]} destination-port {ports[1]} protocol {protocol}"))
        if text is not None:
            match = MATCH.search(text)
            lines.append(f"MATCH {device} {zones[0]}>{zones[1]} {source} -> {destination}:{ports[1]}/{protocol} policy="
                         + (f"{clean(match.group(1), 63)} action={clean(match.group(2), 16)} (matches now)" if match else "? (no policy line in the reply)"))
            if match:
                values.add(match.group(1).lower())


def deny_spike(devices: list, leads: dict, command, sleep, lines: list, values: set) -> dict:
    """Hit-count deltas for the deny policies (the history sources' rules first), then the busiest pairs on the first device."""
    rules = {rule.lower() for rule in leads.get("rules") or []}
    firing = False
    for device in devices[:2]:  # two reads each: at most 4 of the 8 commands
        before = attempt(lines, f"HITCOUNT {device}", lambda: hit_counts(command(device, "show security policies hit-count")))
        if before is None:
            continue
        sleep(DELTA_SECONDS)
        after = attempt(lines, f"HITCOUNT {device}", lambda: hit_counts(command(device, "show security policies hit-count")))
        if after is None:
            continue
        values.add(device.lower())
        deltas = sorted(((key, entry["count"] - before.get(key, {"count": entry["count"]})["count"], entry) for key, entry in after.items()
                         if entry["action"] == "deny" or entry["policy"].lower() in rules), key=lambda item: (-item[1], item[0]))
        named = [entry for entry in deltas if entry[2]["policy"].lower() in rules]
        shown = (named + [entry for entry in deltas if entry not in named])[:6]
        lines.append(f"HITCOUNT {device} over {DELTA_SECONDS}s: " + (", ".join(f"{clean(key, 80)} +{delta} (total {entry['count']}, {entry['action']})" for key, delta, entry in shown) or "no deny policies"))
        firing = firing or any(delta > 0 for _, delta, _ in named or deltas)
        values |= {entry["policy"].lower() for _, _, entry in shown}
    pair_lines(devices[0], leads.get("pairs") or [], command, lines, values)
    return {"firing_now": firing}


def alert(device: str, facts: dict, leads: dict, command, sleep, lines: list, values: set) -> dict:
    """The signature's IDP counter read twice, then the matching policy for the busiest pairs."""
    signature = str(facts.get("signature", ""))
    before = attempt(lines, f"IDP {device}", lambda: attack_counts(command(device, "show security idp attack table")))
    signals = {}
    if before is not None:
        sleep(DELTA_SECONDS)
        after = attempt(lines, f"IDP {device}", lambda: attack_counts(command(device, "show security idp attack table")))
        if after is not None:
            now = next((count for attack, count in after.items() if attack.lower() == signature.lower()), None)
            earlier = next((count for attack, count in before.items() if attack.lower() == signature.lower()), now)
            if now is None:
                lines.append(f"IDP {device} {clean(signature)}: not in the attack table now (the table is cleared on reboot or by an operator)")
            else:
                lines.append(f"IDP {device} {clean(signature)} hits={now} change_over_{DELTA_SECONDS}s=+{now - earlier}")
                signals["firing_now"] = now > earlier
            values |= {device.lower(), signature.lower()}
    pair_lines(device, leads.get("pairs") or [], command, lines, values)
    return signals


def quiet(device: str, run, command, lines: list, values: set) -> dict:
    """Reachable? Rebooted? Is the log stream still configured?"""
    facts = attempt(lines, f"DEVICE {device}", lambda: run("gather_device_facts", {"router_name": device}))
    if facts is None:
        lines.append(f"DEVICE {device}: did not answer (unreachable from the Junos MCP server, or the server is down)")
        return {"still_stale": True}
    try:
        data = json.loads(facts)
    except ValueError:
        data = {}
    data = data.get(device, data) if isinstance(data, dict) else {}
    lines.append(f"DEVICE {device} reachable model={clean(data.get('model'), 30)} version={clean(data.get('version'), 30)}")
    values.add(device.lower())
    booted = attempt(lines, f"UPTIME {device}", lambda: uptime(command(device, "show system uptime")))
    if booted is not None:
        lines.append(f"UPTIME {device} booted={clean(booted.get('booted'), 60)} last_configured={clean(booted.get('configured'), 60)}")
    config = attempt(lines, f"LOGCONFIG {device}", lambda: log_config(command(device, "show configuration security log")))
    if config is not None:
        lines.append(f"LOGCONFIG {device} mode={clean(config['mode'], 12)} format={clean(config['format'], 16)} streams="
                     + (",".join(f"{clean(stream['name'], 30)}->{clean(stream['host'], 60)}({clean(stream['format'] or config['format'], 16)})" for stream in config["streams"]) or "none configured"))
    return {}
