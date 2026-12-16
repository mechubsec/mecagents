"""The SDC gatherer: context, never history. SDC's management API (through rustsdcmcp, read-only, one tenant) has no logs,
events or counters, so it cannot say what happened or whether it is still happening, and it never sets `last_hour`.
It can say whether SDC still reaches the device, whether the device was changed outside SDC, and whether SDC pushed a
config version inside socbot's window (a deny spike ten minutes after a policy change reads differently).

Per item: one `list_sdc_devices` page to find the firewalls, then `list_sdc_config_versions` for each (at most
MAX_DEVICES). At most 4 calls. A firewall is found by SDC's device `name` or by `system_info.host_name`: on a live tenant
(2026-12-08) the `name` was a generated id and the hostname (SRX08) was only in system_info. The connection state is
`combined_state` (then `login_connection_state`), `UP` when connected. For firewall-quiet, a device SDC sees as not
connected sets `still_stale`.

Not yet here: the intended firewall and IPS rules (`list_sdc_firewall_rules`, `list_sdc_ips_rules`). They need the
device's policy, and the mapping from device to policy is not verified on a live tenant.

The device fields above were read from a live tenant. The config-version entries were not: the lab's read token was
refused `list_sdc_config_versions` (HTTP 403), so their time and version fields are still read leniently (several names
per field)."""

import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "lib"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import sources  # noqa: E402
from summary import clean, iso  # noqa: E402

SDC_MCP = os.environ.get("SOCAGENT_SDC_MCP", "sdc-socagent")  # entry in the Hermes config with a read-only, tenant-scoped token
TENANT = os.environ.get("SOCAGENT_SDC_TENANT", "")
TOOLS = ("list_sdc_devices", "list_sdc_config_versions")
PAGE = 100
MAX_DEVICES, VERSIONS_SHOWN = 3, 3
CONNECTED = {"up", "connected", "online", "reachable"}  # combined_state and login_connection_state read UP on a live tenant


def field(entry: dict, *names):
    """The first of `names` present in the entry (None when none is)."""
    return next((entry[key] for key in names if isinstance(entry, dict) and entry.get(key) not in (None, "")), None)


def moment(value) -> float | None:
    """A timestamp as epoch seconds: epoch seconds or milliseconds, or ISO 8601; None when unreadable."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return value / 1000 if value > 1e11 else float(value)
    try:
        parsed = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).timestamp()


def gather(item: dict, at: float, since: float | None, leads: dict, call=None, mapping: dict | None = None) -> dict:
    """SDC context for the item's firewalls: {values, rows, summary, signals, calls}. `call(tool, arguments)` returns one
    parsed reply (default: rustsdcmcp over MCP)."""
    if call is None:
        if not TENANT:
            raise RuntimeError("SOCAGENT_SDC_TENANT is not set")
        from mcp import mcp_call_tools  # mecbots' lib

        def call(tool, arguments):
            return mcp_call_tools(SDC_MCP, [(tool, arguments)])[0]
    made: list = []

    def ask(tool: str, arguments: dict):
        if tool not in TOOLS:
            raise ValueError(f"{tool} is not a tool the SDC gatherer may call")
        made.append((tool, arguments))
        reply = call(tool, {"tenant": TENANT, **arguments})
        if not isinstance(reply, dict) or "error" in reply:
            raise RuntimeError(f"{tool}: {str(reply)[:150]}")
        return reply

    kind, facts = item["kind"], item["facts"]
    start = at - 24 * 3600 if since is None else since
    wanted = [facts.get("firewall", "")] if kind == "firewall-quiet" else [facts.get("observer", "")] if kind == "new-high-alert" else list(leads.get("firewalls") or [])
    wanted = [sources.firewall_name(firewall, "sdc", mapping) for firewall in wanted if firewall][:MAX_DEVICES]
    lines, values, signals = [], set(), {}
    if not wanted:
        lines.append("SDC no firewall to look up: " + ("the history sources named none for this deny spike" if kind == "deny-spike" else "none in the item"))
        return {"values": values, "rows": 0, "summary": "\n".join(lines), "signals": signals, "calls": made}
    page = ask("list_sdc_devices", {"from": 0, "size": PAGE})
    devices = [entry for entry in page.get("items") or [] if isinstance(entry, dict)]
    by_name: dict = {}
    for entry in devices:  # SDC's `name` can be a generated id; the firewall's own hostname is in system_info.host_name
        info = entry.get("system_info") if isinstance(entry.get("system_info"), dict) else {}
        for known in (field(entry, "name", "hostname", "device_name"), field(info, "host_name", "hostname")):
            if known:
                by_name.setdefault(str(known).lower(), entry)
    more = " (first page only: the tenant has more devices)" if page.get("continuation_token") or len(devices) >= PAGE else ""
    for firewall in wanted:
        device = by_name.get(firewall.lower())
        if device is None:
            lines.append(f"DEVICE {clean(firewall, 40)}: not found in SDC{more}")
            continue
        status = field(device, "combined_state", "login_connection_state", "connection_status", "status")
        drift = (device.get("oob_drift") or {}).get("state") if isinstance(device.get("oob_drift"), dict) else None
        lines.append(f"DEVICE {clean(firewall, 40)} sdc_state={clean(status, 30)} login={clean(field(device, 'login_connection_state'), 30)}"
                     f" management={clean(field(device, 'management_state'), 30)} sync={clean(field(device, 'device_sync_status'), 30)}"
                     f" config_state={clean(field(device, 'device_config_state'), 30)} out_of_band={clean(drift, 30)}")
        values |= {firewall.lower(), str(field(device, "name") or "").lower()} - {""}
        if kind == "firewall-quiet" and status is not None:
            signals["still_stale"] = signals.get("still_stale", False) or str(status).lower() not in CONNECTED
        uuid = field(device, "uuid", "id", "device_uuid", "device_id")
        if not uuid:
            lines.append(f"CONFIG {clean(firewall, 40)}: SDC gave no device id, versions not asked")
            continue
        try:
            reply = ask("list_sdc_config_versions", {"device_uuid": str(uuid)})
        except Exception as exc:
            refused = " (refused: is the token scoped for list_sdc_config_versions?)" if "403" in str(exc) else ""
            lines.append(f"CONFIG {clean(firewall, 40)}: not available ({clean(str(exc), 100)}){refused}")
            continue
        entries = [entry for entry in reply.get("items") or reply.get("versions") or [] if isinstance(entry, dict)]
        stamped = [(moment(field(entry, "created_at", "creation_time", "timestamp", "created", "commit_time", "time")), entry) for entry in entries]
        inside = sorted(((when, entry) for when, entry in stamped if when is not None and start <= when <= at), key=lambda pair: -pair[0])
        unstamped = sum(1 for when, _ in stamped if when is None)
        for when, entry in inside[:VERSIONS_SHOWN]:
            lines.append(f"CONFIG {clean(firewall, 40)} version={clean(field(entry, 'version', 'version_number', 'id', 'uuid'), 40)} at {iso(when)}"
                         f" by={clean(field(entry, 'created_by', 'user', 'author'), 40)}")
        lines.append(f"CONFIG {clean(firewall, 40)} versions_in_window={len(inside)}" + (f" ({unstamped} without a readable time)" if unstamped else ""))
    return {"values": values, "rows": 0, "summary": "\n".join(lines), "signals": signals, "calls": made}
