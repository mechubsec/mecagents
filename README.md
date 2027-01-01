<p align="center"><img src="docs/assets/mechub-mark.svg" width="64" alt="mechub mark"></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/core-axiom.svg">
    <img src="docs/assets/core-axiom-light.svg" width="604" alt="Core axiom: Deterministic decides. The model explains. A human approves.">
  </picture>
</p>

<h1 align="center">mecagents</h1>

<p align="center">
  <a href="https://github.com/mechubsec/mecagents/releases"><img alt="mecagents version" src="https://img.shields.io/github/v/release/mechubsec/mecagents?label=mecagents&color=BA3909"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-393834.svg"></a>
</p>

Four example agents that add on to [mecbots](https://github.com/mechubsec/mecbots) and use a local model to review a firewall, explain configuration drift or judge security events. The model gets read-only access to one device or no tools at all, and code checks every finding before it is reported. It is alpha quality.

## How to install

### Manual

You need Linux with systemd, Python 3.11+, PyYAML, an OpenAI-compatible model server, [Hermes Agent](https://github.com/NousResearch/hermes-agent) v1.0.3 or newer, a Discord server you administer, a Junos MCP server such as [rustjunosmcp](https://github.com/mechubsec/rustjunosmcp), and the [fwskillsshare](https://github.com/mechubsec/fwskillsshare) skills installed for Hermes. `socagent` needs [other sources](docs/agents/socagent.md).

Copy the agents into a mecbots checkout (skip the first line if you have one), then run the tests with [`uvx`](https://docs.astral.sh/uv/):

```sh
git clone https://github.com/mechubsec/mecbots ~/mecbots
git clone https://github.com/mechubsec/mecagents /tmp/mecagents
cp -r /tmp/mecagents/bots /tmp/mecagents/lib /tmp/mecagents/tests /tmp/mecagents/systemd ~/mecbots/
cd ~/mecbots && uvx --with pyyaml pytest -q tests
```

Before the first run, [create a read-only token for one device](docs/SETUP.md#2-a-read-only-token-for-one-device) and [the restricted Hermes profile](docs/SETUP.md#4-the-restricted-hermes-profile). A run stops if the model is offered any other tool.

### With an AI agent

Paste this into your AI coding agent:

```text
Install mecagents from https://github.com/mechubsec/mecagents by following
guides/agent-install.md in its latest release tag. It needs Linux with systemd,
Python 3.11+, a working mecbots install in ~/mecbots, Hermes Agent v1.0.3 or
newer, an OpenAI-compatible model server, a Junos MCP server and the
fwskillsshare skills; ask before installing anything.
Review the files, then copy bots, lib, tests and systemd into ~/mecbots.
Ask me which agents to run, which MCP server and which one device each may read,
and which model server and model to use.
Never ask me to paste a password, token or key into chat; I will create the
read-only token and store it myself.
Show me every command, and stop for my approval before you copy files into
~/mecbots, write a Hermes profile, connect to a device or enable a timer.
It worked if "uvx --with pyyaml pytest -q tests" passes in ~/mecbots and the
preflight in docs/SETUP.md step 4 offers exactly tool_search, tool_describe and
tool_call.
```

## How to use

Set the agent's device and model server [in a drop-in](docs/SETUP.md#6-configure-and-schedule). Each agent has two steps: a collect that reads the device and runs the model, and a report.

```sh
cd ~/mecbots
python3 -I bin/run_bot.py pcicomplyagent.collect --dry-run   # run the real collect, post nothing
python3 -I bin/run_bot.py pcicomplyagent --dry-run           # print the report, post nothing
```

When both look right, schedule them:

```sh
mkdir -p ~/.config/systemd/user
cp -r systemd/labbot@.service systemd/labbot*pcicomplyagent* ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now labbot-pcicomplyagent-collect.timer labbot-pcicomplyagent.timer
```

The four agents, the rules that contain them and the other guides are in [docs/REFERENCE.md](docs/REFERENCE.md). Read the [known issues](docs/CAVEATS.md) before you rely on a result.

Report vulnerabilities privately through the [report form](https://github.com/mechubsec/mecagents/security/advisories/new), not in a public issue; see the [security policy](https://github.com/mechubsec/.github/blob/main/SECURITY.md).

## Version history

Versions and the features added in each one are in [CHANGELOG.md](CHANGELOG.md).

---

> **Unofficial / community project.** This is an independent project. It is not affiliated with, endorsed by, sponsored by or supported by Discord, Nous Research, Hewlett Packard Enterprise, Juniper Networks, Palo Alto Networks, Ubiquiti or Grafana Labs. Product names and trademarks belong to their owners and are used only to say what this software works with. For product support and licensing, contact the vendor.

<p align="center"><sub>a mechub project · <a href="https://github.com/mechubsec">github.com/mechubsec</a></sub></p>
