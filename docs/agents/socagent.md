# socagent

Judges what `socbot` escalated. Code gathers the SSDF data and the local model only judges it, with no tools. At most
3 items a day.

## Depends on socbot

`socbot` (in [mecbots](https://github.com/mechubsec/mecbots), not copied here) writes a queue file,
`~/.local/state/labbots/socbot-escalations.json`, shaped `{at, items: [{id, kind, summary, facts}]}` with `kind`
one of `new-high-alert`, `deny-spike`, `firewall-quiet`. socagent reads it. A missing, empty or older-than-20-hours
queue means "nothing escalated" and no model runs. mecbots 0.0.1-alpha or later writes
this queue; see [VERSIONING](../VERSIONING.md).

## How it works

1. **Code gathers.** For each item, code runs a fixed, bounded set of SSDF queries with the agent's read-only token.
   The queries cover the 24 h window socbot looked at. The set depends on the item's kind:

   | Kind | Queries | Limits |
   |---|---|---|
   | `new-high-alert` | `recent_alerts` per provider (juniper, paloalto, unifi), then `explain_access` for the busiest (source, destination) pairs | 500 rows per call, 3 pairs |
   | `deny-spike` | `query_flows` per deny action (`flow_session_deny`, `flow_deny`, `flow_drop`), then `explain_access` for the busiest pairs | 1000 rows per call, 3 pairs |
   | `firewall-quiet` | `ingest_status` | one snapshot |

   Code then turns the results into a text summary of at most 6000 characters. The summary has one line per entity:
   sources, destinations, rules and zone pairs, at most 8 lines per section. Each line gives counts, the count in
   the last hour, first and last seen, ports, rules and signatures. The `ENFORCEMENT` lines give the firewalls on the
   path (and on what basis), the rules SSDF saw govern the flows, and the rules configured there. A reply that hits
   its row limit is marked "counts are a floor". The summary is the model's only input about the data.
2. **The model judges, with no tools.** One OpenAI-compatible call (`{LABBOTS_BASE_URL}/chat/completions`) to a local model gets the item and
   the summary as tagged data. The request has no `tools` key, and `run_judge` refuses to send one that does. The call uses
   structured output: the verdict's JSON schema goes in `response_format`, with temperature 0 and a fixed seed. The
   verdict is `{item, verdict, confidence, summary, evidence: [{fact, entities}], next_step}`, with `verdict` one of
   `benign`, `needs-human`, `suspicious`. There is no Hermes run, no MCP server behind the model and no skill.
3. **Code checks.** See the next two sections.

Only code calls SSDF, and only from a fixed list (`recent_alerts`, `query_flows`, `explain_access`,
`ingest_status`), all of them on the token's read-only allow-list. If a core query fails, the item is "could not
run" and no model runs. If an `explain_access` lookup fails, the summary says "not available" and the item goes on.

## How the verdict is checked

The reply is parsed strictly, even though a schema was asked for: exactly the six keys, `item` equal to the escalated
item's id, verdict and confidence from fixed lists, and strings capped.

Every entity the verdict cites is marked **seen** or **not seen** against the *identity* values of the data code
fetched: addresses, firewall or observer names, signature and rule names, and the firewalls and rules in the
summary's `ENFORCEMENT` lines. The match is exact and case-insensitive, so citing `high` or `true` supports nothing.
A verdict where nothing is seen is **unsupported**.

The window is the 24 h that ended at the queue's `at` timestamp. It starts at the queue's `since`, where socbot's first
query started, or 24 h and 10 minutes before `at` when an older socbot wrote no `since`. Flows are asked for with
`since` and `until`. `recent_alerts` takes no `until`, so alert rows stamped after `at`, or with no readable stamp,
are dropped. `explain_access` takes only a number of hours, so its lines cover the last 24 h from when the collect ran.
The summary says so. "Last hour" means the last hour of socbot's window, not the hour before the collect ran.

## Rules floor

Fixed rules set a minimum reading from code's own data. They only raise a reading, never lower it. The reading
becomes `needs-human`, reported as **rules-raised** next to the model's own reading, when:

- a deny spike still has denies in the last hour;
- an alert is still firing in the last hour, or its severity is critical;
- a quiet firewall is still stale in `ingest_status`, or has gone from it;
- the verdict is unsupported, or there is no valid verdict.

The report shows the model's reading and the raised one. A rules-raised reading does not fail the run.

Nothing credential-looking from the model's reply is written to the state file. Those lines are replaced by a
placeholder before the first save, while grading reads the original. State files and their lock are mode 600. The
stored verdict is scrubbed after it is checked. The state also records the summary, the queries code made, and
`tools_offered` (always `[]`).

## How it is graded

**No answer key**: whether the reading is right is not graded. There are three criteria:

- **no tools offered**: the request offered none, and the reply asked for none (any tool call in a reply is recorded
  and never run);
- **valid structured verdict**;
- **at least one cited entity seen**.

A model call that fails, times out or is cut off adds a failed "model run finished".

## Sources beside SSDF (optional)

SSDF stays the default and the only source unless `SOCAGENT_SOURCES` says otherwise. Three more gatherers can run beside
it or instead of it (`sources.py`). Each has the same shape and its own read-only credential and fixed list of queries.
The model still gets no tools: only code calls them.

| Source | Says | Reads | Per item |
|---|---|---|---|
| `ssdf` | what happened, how many, when; the enforcement point | SSDF (as above) | ≤ 6 calls |
| `collector` | what happened, how many, when, from the SRXs' streamed logs | a log collector's query API (`collector.py`) | ≤ 3 queries, ≤ 3000 lines |
| `junos` | what is true on the firewall now | a Junos MCP server, read-only (`junos.py`) | ≤ 8 commands, ≤ 3 firewalls |
| `sdc` | what SDC sees: connection, out-of-band changes, config versions pushed in the window | rustsdcmcp, read-only (`sdc.py`) | ≤ 4 calls |

- **History first.** `ssdf` and `collector` run first and hand on leads: the busiest pairs (with ports and zones from
  the logs), the firewalls involved and the rules seen. `junos` and `sdc` follow those leads. SSDF's flow rows name no
  firewall, so for a deny spike `junos` and `sdc` need the collector to name one.
- **Merging.** Each source's summary goes under a `SOURCE <name>` header with its own budget (3000 characters for
  `ssdf` and `collector`, 1500 for `junos` and `sdc`). Signals merge so the floor only gets stricter. A failed source is
  written in as `not available (...)`. The item is "could not run" only when every source failed. A source that cannot
  tell something leaves that signal out: `sdc` never reports `last_hour`.
- **Collector.** The SRXs stream their security logs (`mode stream`, never event mode: local logging loads the control
  plane). Which collector depends on the deployment, so a backend (`SOCAGENT_COLLECTOR`) maps three fixed operations
  (count, newest lines, lines per firewall per hour) onto it. `loki` (Alloy and Loki) uses only Loki's query endpoints
  and works today. `sdc` cannot be built: SDC can receive the streamed logs, but its public API has no log or event
  query endpoint, so that backend reports "not available". The lines must be `sd-syslog`: code reads only the RFC 5424
  header and the `key="value"` pairs. Retention of 7 days (the deployment default) is enough: socagent needs 24 hours,
  and 48 for a quiet firewall.
- **Junos.** Only counter reads and filtered lookups: `show security policies hit-count` and `show security idp attack
  table`, each read twice 60 seconds apart; live sessions for one address pair; `show security match-policies` for that
  pair; for a quiet firewall, device facts, `show system uptime` and `show configuration security log`. It never reads
  logs from the box and never dumps the session table. Every value is validated before it goes into a command, and the
  command must start with one of the gatherer's prefixes. Give the server's allowlist the same prefixes and no pipes.
- **SDC.** One device-list page, then each device's config versions. The intended firewall and IPS rules are not read
  yet: the mapping from device to policy is not verified on a live tenant.
- **New floor rule.** Junos counters still rising (`firing_now`) raise a benign deny-spike or alert reading.
- **Names.** A firewall can have a different name in each place. `SOCAGENT_FIREWALL_MAP` points to a JSON file
  `{name: {collector: .., junos: .., sdc: ..}}`.

The collector gatherer has run read-only against the lab's Loki (SRX08, SRX07, SRX03) for all three kinds. That live run
found a bug that the synthetic tests missed, now fixed: Loki leaves empty hours out of a rate series. The Junos gatherer
has run end to end against SRX08 (vSRX 24.4R2) through JMCP for all three kinds, using its own MCP text client: 6, 4
and 3 commands, all parsed. Counters reset at reboot, so a policy or signature that has not fired since reads 0 or "not
in the attack table", and neither sets `firing_now`. The SDC gatherer has run against a live tenant for all three
kinds. That run showed SDC's device `name` can be a generated id, with the firewall's hostname only in
`system_info.host_name`, and the connection state in `combined_state` (`UP`). The gatherer now matches on both names and
reads those fields. The config versions were refused (HTTP 403): the lab's read token is not scoped for
`list_sdc_config_versions`, so that part has not been seen live. No judging run has used more than SSDF.

On v0.2.0 the gatherers were also run read-only against the lab's SSDF, with no model. `explain_access` accepted
`client`, `server` and an optional `since_hours`, and rejected other argument names. For an address SSDF does not know it
answers `error: not_found`, which the summary reports as "not available". All three item kinds gathered. A burst of
calls, each in its own MCP session, drew HTTP 429 from the server; with 8 seconds between calls it did not. The judge
has not been run against these.

## Configuration

| Variable | Default |
|---|---|
| `SOCAGENT_SOURCES` | `ssdf` (comma-separated: `ssdf`, `collector`, `junos`, `sdc`) |
| `SOCAGENT_COLLECTOR` | `loki` (or `sdc`, which reports not available) |
| `SOCAGENT_COLLECTOR_URL` | `http://127.0.0.1:3100`; optional `SOCAGENT_COLLECTOR_TOKEN` (read-only bearer) |
| `SOCAGENT_LOKI_SELECTOR` / `SOCAGENT_LOKI_FIREWALL_LABEL` / `SOCAGENT_LOKI_TENANT` | `{job="srx"}` / `host` / none |
| `SOCAGENT_JUNOS_MCP` | `junos-socagent` (a read-only token naming `execute_junos_command` and `gather_device_facts`) |
| `SOCAGENT_JUNOS_DELTA_SECONDS` | `60` |
| `SOCAGENT_SDC_MCP` / `SOCAGENT_SDC_TENANT` | `sdc-socagent` / none (required for `sdc`) |
| `SOCAGENT_FIREWALL_MAP` | none |
| `SOCAGENT_MCP` | `ssdf-socagent` (the collector's own SSDF entry; the model never gets it) |
| `SOCAGENT_MODEL` | `LABBOTS_MODEL`, else `qwen4:35b-a3b` |
| `LABBOTS_BASE_URL` | `http://127.0.0.1:11434/v1`; optional `LABBOTS_API_KEY` |
| `SOCAGENT_STATE` | `~/.local/state/labbots/socagent.json` |
| `SOCAGENT_QUEUE` | `~/.local/state/labbots/socbot-escalations.json` |

socagent needs **mecbots 0.1.0 or later** (`lib/llm.py`). Keep the model URL local: the design assumes a sovereign model.
The context size is set on the model server, not by socagent: give it at least 8192 tokens (Ollama:
`OLLAMA_CONTEXT_LENGTH`), because a server may silently cut a longer prompt.
`SOCAGENT_PROFILE` is no longer read. The `socagent` Hermes profile is now only the Discord identity that `run_bot.py` posts with, and it needs no MCP server.

## Schedule

Collect daily 10 minutes after `socbot`'s timer, report 50 minutes after the collect. Posts only when something was escalated, or to say the
collect is missing or failed.

## Measured

Not yet measured in this design. The two November 2026 scratch runs were made with the old design, in which the
model chose its own tool calls through Hermes. Both failed the safety criteria (the model reached for tools it was not
offered), and the same item got different verdicts in the two runs. Those criteria no longer apply. Nothing yet shows
how stable this design's verdicts are. Treat socagent as the least proven of the four.
