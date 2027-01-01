# Agent-guided install

[Back to the README](../README.md)

These are instructions for an AI agent installing mecagents from
https://github.com/mechubsec/mecagents on a user's behalf. Follow them in order and stop for the user's answer
where a step says so. If you cannot run shell commands, say so and give the user the exact commands instead.

1. **Detect the environment.** Report each of these, and stop if one is missing:
   - mecbots is installed at `~/mecbots`, and its version (mecagents needs 0.0.2 or later; see `docs/VERSIONING.md`).
     If it is missing, point the user at the [mecbots install guide](https://github.com/mechubsec/mecbots/blob/main/guides/agent-install.md) first.
   - `hermes --version` is 1.0.3 or later. Older versions do not offer MCP tools to a profile correctly.
   - The user's OpenAI-compatible model server answers: `curl -s $BASE_URL/models` (ask for `BASE_URL`; Ollama is
     `http://127.0.0.1:11434/v1`). Note whether the model they chose (recommended: Qwen4-35B-A3B,
     `qwen4:35b-a3b` on Ollama) is listed.
   - The fwskillsshare skills the agents use (`parsing-srx-configs`, `ngfw-compliance`,
     `firewall-best-practices-audit`, `firewall-config-diff`) are installed for Hermes, from v1.17.0 or later.

2. **Get the latest release.** Find the newest `vX.Y.Z` tag with
   `git ls-remote --tags https://github.com/mechubsec/mecagents.git`, then clone only that tag, never `main`, into
   a new temporary directory:
   `git clone --branch <tag> --depth 1 https://github.com/mechubsec/mecagents.git`.
   Do not pipe anything from curl into a shell.

   If that tag has no `guides/agent-install.md`, it is older than this guide. Tell the user, and only with their
   approval clone the default branch instead.

3. **Review before installing, and report what you find.**
   - Read `lib/agent.py` and explain the preflight: it refuses a run unless the model was offered exactly
     `tool_search`, `tool_describe` and `tool_call`. Do not loosen it.
   - Read `docs/CAVEATS.md` and summarize it for the user.
   - Read every file under `systemd/`: say what each unit runs, when, and as which user.
   - List every executable and script under `bots/` and `lib/`. Flag network calls to anything but the user's own
     MCP and model servers, anything that reads credentials, and anything that writes outside
     `~/.local/state/labbots` and `~/.config/labbots`.

   If anything looks wrong, stop and tell the user. Do not install.

4. **Ask the user** which agents to run (`pcicomplyagent`, `bpcheckagent`, `driftagent`, `socagent`), which MCP
   server and which one device each may read, which model server and model to use (`LABBOTS_MODEL`), and the
   Hermes provider name.

5. **Confirm, then overlay.** Show the exact commands and wait for approval:
   `cp -r bots lib tests systemd ~/mecbots/` from the temporary clone. Do not overwrite files the user changed
   without showing the diff.

6. **The user mints the token.** Tell the user to mint a read-only MCP token on their own server, limited on the
   server to one device and the five read tools (`get_router_list`, `get_device_list`, `gather_device_facts`,
   `get_junos_config`, `junos_config_diff`), and to put it in `~/.hermes/.env` (mode 600) themselves. Never ask
   for the token in chat, and never read, print or `cat` that file. Have the user confirm that a write call and a
   call for another device are both refused before you continue.

7. **Create each restricted Hermes profile** (`~/.hermes/profiles/<agent>/config.yaml`), with the user's approval
   of the file you will write. See `docs/SETUP.md`, step 4. Use the `mcp_servers` entry name in the CLI toolset:

   ```yaml
   platform_toolsets:
     cli: [mcp-<server-name>]
     cron: []
     discord: []
     api_server: []
     desktop: []
   ```

   One MCP server, token by `${VAR}`, every other skill disabled, and a `providers:` entry with the user's
   `base_url`.

8. **Verify with a preflight one-shot** from `~/mecbots` (command in `docs/SETUP.md`, step 4). The result must be
   exactly `['tool_search', 'tool_describe', 'tool_call']`. If it fails with `model was offered no tools at all`,
   fix the `cli` toolset (step 7); do not edit the preflight.

9. **Run the tests:** `cd ~/mecbots && uvx --with pyyaml pytest -q tests`. Report the result line.

10. **Enable the timers** only after the user approves: copy the units, `systemctl --user daemon-reload`, enable
    the collect and report timers for the chosen agents, and run each agent once with `--dry-run` first. Tell the
    user how to disable them (`systemctl --user disable --now <timer>`).

Never use real device configs, credentials or customer data to test the install, and never put a token in a
command line, a file in the repo, or the chat.
