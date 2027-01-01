# Setup

## Prerequisites

- Linux with systemd user units, Python 3.11+, PyYAML.
- An OpenAI-compatible model server: Ollama, llama.cpp / llama-swap, LM Studio, vLLM or Unsloth Studio. Recommended model: Qwen4-35B-A3B (Ollama `qwen4:35b-a3b`; for better tool calling, an Unsloth GGUF at Q6_K or Q8_0 through llama.cpp). Set `LABBOTS_MODEL` (all agents) or `<AGENT>_MODEL` to the name your server uses.
- [Hermes Agent](https://github.com/NousResearch/hermes-agent) **v1.0.3 or later** (`hermes` on PATH; check `hermes --version`). Since v1.0.0 an empty `cli` toolset gives the model no tools at all, MCP included; see step 4.
- A Junos MCP server with a device to audit (pcicomplyagent, bpcheckagent, driftagent). socagent needs an SSDF MCP server and the escalation queue from `socbot`; it can also read a log collector, a Junos MCP server and rustsdcmcp (optional, see [socagent](agents/socagent.md#sources-beside-ssdf-optional)).
- A working [mecbots](https://github.com/mechubsec/mecbots) 0.1.0 or later install, and a Discord server you administer.
- Skills `parsing-srx-configs`, `ngfw-compliance`, `firewall-best-practices-audit`, `firewall-config-diff` from [`mechubsec/fwskillsshare`](https://github.com/mechubsec/fwskillsshare) **v1.17.0 or later** (older releases have `pci-ngfw-compliance` instead of `ngfw-compliance`), installed for Hermes where the agent's profile finds them: its own `skills/` folder, its `skills.create_dir` or a folder in its `skills.external_dirs`.

## 1. Overlay onto mecbots

```sh
git clone https://github.com/mechubsec/mecbots ~/mecbots
git clone https://github.com/mechubsec/mecagents /tmp/mecagents
cp -r /tmp/mecagents/bots /tmp/mecagents/lib /tmp/mecagents/tests /tmp/mecagents/systemd ~/mecbots/
```

This repo has the same tree shape as mecbots and does not carry its runner or MCP client. **Tests are run from the
overlaid tree**, not from this repo alone:

```sh
cd ~/mecbots && uvx --with pyyaml pytest -q tests
```

## 2. A read-only token for one device

Mint a token on your Junos MCP server that is limited **on the server** to:

- the five read tools: `get_router_list`, `get_device_list`, `gather_device_facts`, `get_junos_config`, `junos_config_diff`;
- one device.

Use your server's own token tooling (for rust-junosmcp, its `token` command; check its help for scope options).
One token per agent, so one can be revoked alone. Then test it: a write call (`load_and_commit_config`) and a call
for another device must both be refused. Do not continue until they are. For socagent, mint an SSDF token scoped to
read tools only, with no SQL and no re-identification. Code calls four: `recent_alerts`, `query_flows`,
`explain_access`, `ingest_status` ([socagent](agents/socagent.md)). Only the collector uses this token; socagent's
model never gets it.

## 3. The labbots MCP entry

`lib/mcp.py` finds servers by name in `~/.hermes/config.yaml`. Add one per agent, named as `<AGENT>_MCP`
(defaults: `junos-pcicomplyagent`, `junos-bpcheckagent`, `junos-driftagent`, `ssdf-socagent`):

```yaml
mcp_servers:
  junos-pcicomplyagent:
    url: https://junos.example.net:30031/mcp
    headers:
      Authorization: Bearer ${JUNOS_PCICOMPLYAGENT_TOKEN}
```

`${VAR}` is filled from `~/.hermes/.env` (mode 600; never commit it). This entry is for the collector's own
evidence fetch. Keep it out of the model's profile.

## 4. The restricted Hermes profile

One profile per agent, named like the agent (`~/.hermes/profiles/<agent>/`; step 5 creates it if it does not
exist). Edit its `config.yaml`:

- **only the MCP toolset for the CLI**: `platform_toolsets` lists just `mcp-<server-name>` for `cli` and is empty for every other platform (see below). Hermes names an MCP toolset `mcp-` plus the name of the `mcp_servers` entry;
- **exactly one MCP server**: a `mcp_servers:` block with the model's own entry (the token above, by `${VAR}`);
- **skills**: disable every skill you do not preload;
- **provider**: under `providers:`, an entry whose `base_url` is any OpenAI-compatible server (Ollama `http://127.0.0.1:11434/v1`, llama.cpp / llama-swap, LM Studio, vLLM, Unsloth Studio), named as `LABBOTS_HERMES_PROVIDER` (default `local-ollama`), with long timeouts (the live profile uses 1800 s).

```yaml
platform_toolsets:
  cli: [mcp-junos-pcicomplyagent]   # mcp-<name of the mcp_servers entry below>
  cron: []
  discord: []
  api_server: []
  desktop: []
mcp_servers:
  junos-pcicomplyagent:
    url: https://junos.example.net:30031/mcp
    headers:
      Authorization: Bearer ${JUNOS_PCICOMPLYAGENT_TOKEN}
model:
  provider: local-ollama
  default: qwen4:35b-a3b
providers:
  local-ollama:
    base_url: http://127.0.0.1:11434/v1   # any OpenAI-compatible server
    default_model: qwen4:35b-a3b
    request_timeout_seconds: 1800
    stale_timeout_seconds: 1800
agent:
  reasoning_overrides:
    qwen4:35b-a3b: none
```

`hermes -p <profile> config set` can set the provider and model, but it stores `none` as null for `reasoning_overrides`;
if you use it, edit that line by hand afterwards.

Hermes then offers the model only its deferred-tool bridge for MCP: `tool_search`, `tool_describe`, `tool_call`.
Skill reference files cannot be offered read-only, so the model works from each skill's main file. pcicomplyagent's code adds
the PCI guides of `ngfw-compliance` to the prompt.

**socagent is different.** Its code calls the model server's OpenAI-compatible API (`LABBOTS_BASE_URL`, default
`http://127.0.0.1:11434/v1`, optional `LABBOTS_API_KEY`, as in mecbots; needs mecbots 0.1.0 or later) with no tools, so its profile needs no MCP server and no provider. The profile is only the Discord identity
(step 5). Keep its toolsets emptied all the same.

**Prove the offered tools.** Every collect does this itself: `preflight_offered_tools` runs a trivial one-shot as
the profile, reads the tools Hermes offered from the profile's `state.db`, and refuses the run unless they are
exactly those three. Before that it refuses a run whose skills are not all enabled in the profile. To check by hand, from `~/mecbots`:

```sh
python3 -I -c "import sys; sys.path.insert(0, 'lib'); import agent; print(agent.preflight_offered_tools('pcicomplyagent', 'qwen4:35b-a3b', 'parsing-srx-configs,ngfw-compliance'))"
```

Expected: `['tool_search', 'tool_describe', 'tool_call']`. Anything else raises. Every saved run also records
`tools_offered` and each tool call.

**Troubleshooting.**

- `model was offered no tools at all: refusing to trust this run`: the profile has `platform_toolsets: {cli: []}`.
  Since Hermes Agent v1.0.0 that gives the model no tools, MCP included (Hermes 1.0.3 prints `platform_toolsets
  resolves to zero valid toolsets`); without the preflight the model would invent device data. Set
  `cli: [mcp-<server-name>]` as above, keep the other platforms `[]`, and upgrade to v1.0.3 or later. The preflight is
  right to refuse; do not loosen it.
- `skills not installed or not enabled in Hermes profile <agent>`: Hermes would only log this and run without the skill.
  Install the skill where the profile finds it, or take it off the profile's disabled list, until
  `hermes -p <agent> skills list --enabled-only` shows it.

## 5. Discord identity

One Discord application per agent, as for any bot (mecbots `docs/SETUP.md`, "Discord, per bot"): View Channels and
Send Messages only, then `hermes -p pcicomplyagent gateway setup`. The runner posts with `hermes -p <agent> send`,
so the profile name must equal the agent name; this is why the model profile and the Discord identity are the
same profile (its `discord` toolset is empty, so the model cannot post). Set `LABBOTS_TARGET` as for mecbots.

## 6. Configure and schedule

Site values are environment variables with placeholder defaults; set them in a drop-in such as
`~/.config/systemd/user/labbot@pcicomplyagent.collect.service.d/site.conf`:

```ini
[Service]
Environment=PCICOMPLYAGENT_DEVICE=my-firewall
Environment=LABBOTS_HERMES_PROVIDER=my-ollama
```

For pcicomplyagent, which also has a commit-triggered unit, put the same settings in one optional file instead,
`~/.config/labbots/pcicomplyagent.env` (`KEY=value` lines, mode 600): the weekly collect, the report and the triggered unit all
read it (`EnvironmentFile=-`, shipped in their drop-ins), so a setting reaches every run.

Variables per agent are in `docs/agents/`. Shared: `LABBOTS_MODEL` (default `qwen4:35b-a3b`; `<AGENT>_MODEL` overrides it), `LABBOTS_HERMES_PROVIDER` (default `local-ollama`),
`LABBOTS_TIMEOUT` (set to 2700 by the shipped drop-ins; 4800 for socagent), `LABBOTS_TARGET`.

```sh
mkdir -p ~/.config/systemd/user
cp -r systemd/labbot@.service systemd/labbot*pcicomplyagent* ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now labbot-pcicomplyagent-collect.timer labbot-pcicomplyagent.timer
loginctl enable-linger "$USER"
```

Each agent has a collect timer and a report timer; the shipped drop-ins make the report wait for the collect.
There are no quiet hours: times are in the timers. The collect needs the model loaded; allow for a cold start.

pcicomplyagent derives its key from the device's config; check the zone names (`PCICOMPLYAGENT_UNTRUST_ZONES`, `PCICOMPLYAGENT_CDE_ZONES`) on its page. driftagent records its golden on
the first collect, so make sure the device is in its intended state then.

First check: `python3 -I bin/run_bot.py <agent>.collect --dry-run`, then `python3 -I bin/run_bot.py <agent> --dry-run`.
