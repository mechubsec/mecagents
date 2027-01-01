# Changelog

## Unreleased

## 0.2.0

Still alpha quality. Needs mecbots 0.1.0 or later.

- **Breaking:** socagent calls the OpenAI-compatible `/chat/completions` with a JSON-schema `response_format` at `LABBOTS_BASE_URL` (optional `LABBOTS_API_KEY`), not Ollama's `/api/chat`. `SOCAGENT_OLLAMA_URL`, `LABBOTS_OLLAMA_URL` and `SOCAGENT_NUM_CTX` are no longer read: set `LABBOTS_BASE_URL`, and set the context size on the model server. Ollama users: give the server a context of at least 8192. Not yet verified against a live model.
- driftagent: a run with a valid changes block is graded from those changes, not from the prose; a policy named only in the prose no longer counts. Without a valid block the prose is graded as before. The `object` cap is now 200 characters, so a long `from/to/policy` name is not cut.
- driftagent: the saved state no longer withholds SSH algorithm settings such as `hostkey-algorithm ssh-ed25519`. The shared scrub now has the exemption driftagent's line filter had; every other credential check is unchanged.

## 0.1.1

Still alpha quality. Needs mecbots 0.0.2 or later; the exact socagent window needs mecbots 0.0.3.

- **Needs fwskillsshare v1.17.0 or later.** That release merged `pci-ngfw-compliance` into `ngfw-compliance`. pcicomplyagent still asked for the old name; Hermes only logs a missing skill, so the agent ran without any PCI skill and nothing in the run record said so. Install `ngfw-compliance` for the pcicomplyagent profile and enable it there (#8).
- pcicomplyagent: code adds the skill's PCI guides (`framework-guide.md` and `control-mapping.md`) to the prompt, because the merged skill's main file only points at them and the model cannot open files.
- The preflight of pcicomplyagent, bpcheckagent and driftagent refuses a run when a skill it needs is not installed or not enabled in the Hermes profile.

## 0.1.0

Still alpha quality. Needs mecbots 0.0.2 or later; the exact socagent window needs mecbots 0.0.3.

- **Needs Hermes Agent v1.0.3 or later.** Since v1.0.0 a profile with `platform_toolsets: {cli: []}` gets no tools at all, MCP included, so every run failed the preflight with `model was offered no tools at all`. The profile must now list the MCP toolset for the CLI: `cli: [mcp-<server-name>]`, other platforms `[]`. The preflight is unchanged. Update every agent profile.
- Default model: each agent's `<AGENT>_MODEL` now defaults to `LABBOTS_MODEL`, else `qwen4:35b-a3b` (was `qwen3-coder-next:latest`). Set `<AGENT>_MODEL` to keep the old one. On a 3-run test Qwen4-35B-A3B completed a multi-step MCP task 2 of 3 times against 1 of 3.
- Docs: any OpenAI-compatible model server, a troubleshooting entry for the no-tools error, and an agent-guided install (`guides/agent-install.md`).
- socagent: code gathers, the model judges. Code runs a fixed, bounded set of SSDF queries per item kind (alerts or denied flows for socbot's window, `explain_access` for the busiest pairs, `ingest_status`) and writes a summary of at most 6000 characters, one line per entity. One local Ollama call with no tools and no MCP server judges it, in a JSON schema (structured output). Hermes no longer runs for socagent, and its preflight is gone: the request is checked for tools before it is sent.
- socagent: new criteria (no tools offered, valid structured verdict, at least one cited entity seen) replace the tool-use criteria. Evidence entries no longer name a tool. A fixed rules floor raises a `benign` reading to `needs-human` (reported as rules-raised) for denies or alerts in the last hour, a critical alert, a firewall still quiet, or an unsupported or missing verdict.
- socagent: new `SOCAGENT_OLLAMA_URL` and `SOCAGENT_NUM_CTX`; `SOCAGENT_PROFILE` is no longer read.
- lib/agent.py: `run_ollama_judge` and `offered_tools` for a judge that gets no tools.
- socagent: optional sources beside SSDF (`SOCAGENT_SOURCES`, default `ssdf`, unchanged). `collector` reads the SRXs' streamed logs (stream mode) through a backend. `loki` (Alloy and Loki) works. `sdc` reports not available, because SDC's API has no log query endpoint. `junos` does cheap live reads only: counters read twice, filtered lookups, and for a quiet firewall its facts, uptime and log config. `sdc` adds context: device state, out-of-band changes, config versions in the window. Summaries merge under per-source budgets, a failed source is noted, and the item fails only when every source fails. New floor rule: Junos counters still rising raise a benign reading. The summary helpers moved to `summary.py`.

## 0.0.5

Still alpha quality. Needs mecbots 0.0.2 or later; the exact socagent window needs mecbots 0.0.3.

- pcicomplyagent trigger: a notice's start-or-defer decision and the waiter's check-and-start hold one lock, so a notice that arrives just as a deferred run starts still gets its own run.
- socagent: the evidence window starts at the queue's `since` (written by socbot after mecbots 0.0.2) instead of a fixed 10 minutes before the 24 h; without `since` the padded window is still used, which can admit a few minutes socbot never queried.

## 0.0.4

Still alpha quality.

- pcicomplyagent trigger: a commit notice that arrives during a triggered run (or within the debounce) is kept and gets one more run afterwards, under its own note; it was dropped before.
- pcicomplyagent: the weekly collect and the report are ordered after the triggered unit (new `after-triggered.conf` drop-ins), so a commit just before them no longer makes them wait on the state lock and use up their time limit. Copy the drop-ins and run `systemctl --user daemon-reload`.

## 0.0.3

Still alpha quality. Needs mecbots 0.0.2 or later.

- socagent's evidence window now covers everything socbot queried: socbot (mecbots 0.0.2) stamps its queue after its queries, and socagent starts its window 10 minutes earlier to cover the time those queries took.
- bpcheckagent: a deactivated sub-statement of `then permit` no longer drops the permit from the derived key, and one deactivated member of a bracketed `match` list is honoured.
- driftagent: SSH algorithm-name settings (`hostkey-algorithm`, `key-exchange`, `ciphers`, `macs`) are no longer dropped as key material, so a change to them is reported as drift.

## 0.0.2

Still alpha quality.

- A list saved under a key that merely contains a credential word (a policy named `allow-secret-app`) is withheld as a
  list, so the report no longer prints it one character per item.

## 0.0.1

Still alpha quality.

- README: Discord is not sovereign; a self-hosted ntfy option is planned.

## 0.0.1-alpha

First public release, alpha: `pcicomplyagent`, `bpcheckagent`, `driftagent`, `socagent`, and the shared `lib/agent.py`
(strict findings parser, offered-tool proof, recorded runs, grading). Needs mecbots 0.0.1-alpha or later; see
`docs/VERSIONING.md`.

Included in this release, from review: the parsed findings grade the run (and the report says so); credential fields match as whole
tokens and key material is always dropped; a malformed tool call cannot abort a run; `non-critical` is not a rating; pcicomplyagent's
logged-deny check needs cardholder-zone coverage, a policy name in two zone pairs is judged on both, the triggered unit shares the
weekly instance's environment file and its time budget, and a commit during the weekly collect is deferred; bpcheckagent honours a
deactivated `match dynamic-application`; no credential-looking model text reaches a state file, which is mode 600; socagent's
evidence ends at the queue's timestamp.
- Every save of a run record now scrubs the whole record (all string values and mapping keys; a value under a credential-named key is replaced whole), so text derived from the packet (grade details, findings and verdict notes, tool-call argument keys) is covered too; an existing lock file is tightened to mode 600.
