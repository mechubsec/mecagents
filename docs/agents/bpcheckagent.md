# bpcheckagent

A local model audits one firewall's rulebase and hardening against best practice. Code derives the answer key
from the same config, so there is no hand-made key to maintain.

## Uses

- Skills (from [`mechubsec/fwskillsshare`](https://github.com/mechubsec/fwskillsshare)): `parsing-srx-configs`, `firewall-best-practices-audit`.
- Junos MCP read tools only, through Hermes' tool bridge: `get_router_list`, `get_device_list`, `gather_device_facts`, `get_junos_config`, `junos_config_diff`.
- The model ends with one `json` block: `{"findings": [{rule, check, severity, summary, evidence}]}`.

## How findings are verified

Same four levels as [pcicomplyagent](pcicomplyagent.md): verified, rule exists, absence, unverified. There is no
heuristic fallback: an invalid block means no findings, and the report says why.

## How it is graded

Against a **derived key** (`grading.derive_key`), read from `set security policies` lines of the fetched config:

- every permit policy with source, destination and application all `any` must be named, unless a
  `match dynamic-application` other than `any` narrows it (then it is in neither list);
- a `deactivate security policies ...` line switches off everything at or below its path: a policy, a zone pair or all of them (in
  neither list), or one statement, so a deactivated `match dynamic-application` no longer narrows its policy; a deeper path deactivates one member of a
  `match` list, or a sub-statement of `then permit` (the policy stays a permit);
- if any permit policy has no `log`, the model must say logging is missing;
- a permit policy that is described, logged and narrow must not be rated a defect.

A valid findings block is graded from its parsed findings, not from the prose around it (the report says "graded structured
findings"); without one the text is scored, and the run says so. Nothing credential-looking from the model (its output, any files, its tool-call arguments) is written to the state file: those lines are replaced by a placeholder before the first save, while grading reads the original. State files and their lock are mode 600.

Plus the same tool-use criteria as pcicomplyagent. Limits: only those `set` lines are read (not default policy,
order or shadowing), and policies are matched by name alone.

## Configuration

| Variable | Default |
|---|---|
| `BPCHECKAGENT_DEVICE` | `lab-vsrx` |
| `BPCHECKAGENT_MCP` | `junos-bpcheckagent` |
| `BPCHECKAGENT_PROFILE` | `bpcheckagent` |
| `BPCHECKAGENT_MODEL` | `LABBOTS_MODEL`, else `qwen4:35b-a3b` |
| `BPCHECKAGENT_STATE` | `~/.local/state/labbots/bpcheckagent.json` |

## Schedule

Collect Sunday 22:30, report Monday 07:50.

## Measured (November 2026)

One real run: **9 of 12 criteria**, 75 s of agent time, 6 calls, no tool attempts. It named two of the four
any-to-any rules and did not raise the missing logging. Its findings: 2 verified, 3 rule exists, 2 absence. One run
says little; that run used the previous default model, `qwen3-coder-next` (see [pcicomplyagent](pcicomplyagent.md)).
