<!-- brand:header:start -->
<p align="center"><img src="docs/assets/mechub-mark.svg" width="64" alt="mechub mark"></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/core-axiom.svg">
    <img src="docs/assets/core-axiom-light.svg" width="604" alt="Core axiom: Deterministic decides. The model explains. A human approves.">
  </picture>
</p>

<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/mecagents-wordmark.svg">
    <img src="docs/assets/mecagents-wordmark-light.svg" width="300" alt="mecagents">
  </picture>
</h1>

<p align="center">a mechub project — sovereign network-security automation</p>

<p align="center"><img src="docs/assets/icons/mecagents.png" width="96" alt="mecagents mascot"></p>
<!-- brand:header:end -->

## What this is

Four example **agents**, an add-on to [mecbots](https://github.com/mechubsec/mecbots). A bot is code that
builds a report; its local model only adds advice and has no tools. An agent is riskier: a local model runs
real firewall skills and calls an MCP server itself. Three rules contain it: a **read-only token** scoped to
one device, **no other tools** for the model (proved before every run), and **code that checks every finding**
before it is reported.

**Discord is not sovereign.** It is a cloud service, used here only as the exit point for scrubbed reports;
the full report stays on your machine. A self-hosted push option ([ntfy](https://ntfy.sh)) is planned.

## Install

Needs Linux with systemd, Python 3.11+, PyYAML, an OpenAI-compatible model server (default model Qwen4-35B-A3B, e.g. Ollama `qwen4:35b-a3b`), [Hermes Agent](https://github.com/NousResearch/hermes-agent) v1.0.3 or later and a Junos MCP server.

```sh
git clone https://github.com/mechubsec/mecbots ~/mecbots
git clone https://github.com/mechubsec/mecagents /tmp/mecagents
cp -r /tmp/mecagents/bots /tmp/mecagents/lib /tmp/mecagents/tests /tmp/mecagents/systemd ~/mecbots/
```

Then mint a read-only token and create the restricted Hermes profile: [docs/SETUP.md](docs/SETUP.md).

### Install with your agent

Paste this into Claude Code, Codex or Hermes:

```text
Install mecagents from https://github.com/mechubsec/mecagents by following guides/agent-install.md in its latest release tag. Check that mecbots is installed first, review the files before installing, ask me which agents to run, which MCP server and device each may read and which model server to use, and show me every command before you run it. Never ask me to paste a token into chat.
```

The agent follows [Agent-guided install](./guides/agent-install.md).

## Use

```sh
cd ~/mecbots
python3 -I bin/run_bot.py pcicomplyagent.collect --dry-run   # runs the real collect, posts nothing
python3 -I bin/run_bot.py pcicomplyagent --dry-run           # prints the report
cp -r systemd/labbot@.service systemd/labbot*pcicomplyagent* ~/.config/systemd/user/
systemctl --user enable --now labbot-pcicomplyagent-collect.timer labbot-pcicomplyagent.timer
```

| | Agent | What it does |
|---|---|---|
| <img src="docs/assets/icons/pcicomplyagent.png" width="48" alt=""> | [`pcicomplyagent`](docs/agents/pcicomplyagent.md) | PCI DSS evidence review of one firewall, graded against a key derived from its config |
| <img src="docs/assets/icons/bpcheckagent.png" width="48" alt=""> | [`bpcheckagent`](docs/agents/bpcheckagent.md) | best-practice audit of one firewall, graded against a key derived from its config |
| <img src="docs/assets/icons/driftagent.png" width="48" alt=""> | [`driftagent`](docs/agents/driftagent.md) | explains config drift from a golden copy; the model runs only on drift |
| <img src="docs/assets/icons/socagent.png" width="48" alt=""> | [`socagent`](docs/agents/socagent.md) | investigates what `socbot` escalated, in SSDF event data |

## More

- [docs/SETUP.md](docs/SETUP.md) · [docs/CAVEATS.md](docs/CAVEATS.md) · [docs/VERSIONING.md](docs/VERSIONING.md) · [docs/TRIGGER.md](docs/TRIGGER.md)
- [CHANGELOG.md](CHANGELOG.md) · [LICENSE](LICENSE)
