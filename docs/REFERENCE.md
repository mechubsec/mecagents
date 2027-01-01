# Reference

[Back to the README](../README.md)

<img src="assets/icons/mecagents.png" width="96" alt="mecagents mascot">

## What an agent is

In [mecbots](https://github.com/mechubsec/mecbots), code builds the report and the local model only adds advice, with
no tools. An agent is riskier: a local model runs real firewall skills and calls an MCP server itself. Three rules
contain it:

- a **read-only token** scoped to one device;
- **no other tools** for the model, proved before every run;
- **code that checks every finding** before it is reported.

`socagent` is stricter: code gathers the data, and the model judges it with no tools at all.

**Discord is not sovereign.** It is a cloud service, used here only as the exit point for scrubbed reports; the full
report never leaves your machine. A self-hosted push option ([ntfy](https://ntfy.sh)) is planned.

## Agents

| | Agent | What it does |
|---|---|---|
| <img src="assets/icons/pcicomplyagent.png" width="48" alt=""> | [`pcicomplyagent`](agents/pcicomplyagent.md) | PCI DSS evidence review of one firewall, graded against a key derived from its config |
| <img src="assets/icons/bpcheckagent.png" width="48" alt=""> | [`bpcheckagent`](agents/bpcheckagent.md) | best-practice audit of one firewall, graded against a key derived from its config |
| <img src="assets/icons/driftagent.png" width="48" alt=""> | [`driftagent`](agents/driftagent.md) | explains config drift from a golden copy; the model runs only on drift |
| <img src="assets/icons/socagent.png" width="48" alt=""> | [`socagent`](agents/socagent.md) | judges what `socbot` escalated, from SSDF data that code gathers; the model gets no tools |

## Guides

- [Setup](SETUP.md): prerequisites, the token, the restricted Hermes profile, settings and scheduling
- [Commit trigger](TRIGGER.md) for `pcicomplyagent`
- [Known issues](CAVEATS.md) and [versioning](VERSIONING.md)
- [Agent-guided install](../guides/agent-install.md)
