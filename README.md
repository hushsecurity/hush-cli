# hush-cli

The Hush Security command line interface.

## Install

macOS and Linux, with [Homebrew](https://brew.sh):

```bash
brew install hushsecurity/tap/hush-cli
```

Or with the install script (it checks the download's checksum):

```bash
curl -fsSL https://raw.githubusercontent.com/hushsecurity/hush-cli/main/install.sh | sh
```

Windows: download `hush_windows_<arch>.zip` from the
[latest release](https://github.com/hushsecurity/hush-cli/releases/latest).

From source, with Go 1.24 or later:

```bash
git clone https://github.com/hushsecurity/hush-cli && cd hush-cli && make build
```

The binary is called `hush`.

## Sign in

```bash
hush login            # pick your organization in the browser
hush login --org acme # or name it
```

For an organization outside the default region, add `--api <your Hush API URL>`
(or set `HUSH_API_URL`).

The browser opens your organization's sign-in page; once you sign in, the CLI
keeps a refresh token in your user config folder (`hush/session.json`).
`hush logout` removes it, and your gateway sign-ins.

## Skills

Your organization's admins assign skills to you in Hush. To install them for
your coding agents:

```bash
hush skills list             # what's assigned to you, and what's installed
hush skills show my-skill    # a skill's details and SKILL.md
hush skills sync             # install them, update them, remove unassigned ones
hush skills remove my-skill  # uninstall one; sync then leaves it out
hush skills add my-skill     # install it again
```

`hush status` shows who you're signed in as. `hush skills list --json` prints
JSON for scripts.

Skills are installed once in `~/.agents/skills`, which Codex, Cursor and most
other agents read. Claude Code gets a link to each one in `~/.claude/skills`
(a copy where links aren't allowed, e.g. Windows without developer mode).

Sync only updates or removes skills it installed itself, and leaves other
skills in those folders alone.

### Keep skills current

```bash
hush skills autosync on   # sync whenever Claude Code starts a session
hush skills autosync off
```

This adds a `SessionStart` hook to `~/.claude/settings.json` that runs
`hush skills sync --quiet`. Agents without such hooks share the same skills
folder, so they pick up what it syncs too; or run `hush skills sync` yourself.

## Gateway

For agents that run local (stdio) MCP servers, such as Claude Desktop's chat,
`hush gateway proxy` serves a Hush gateway from this device. To add it to
Claude Desktop (run as yourself, then restart Claude Desktop):

```bash
hush gateway install claude-desktop https://<gateway>/mcp   # --name to rename it
hush gateway uninstall claude-desktop
```

From an MDM script running as root, run it as the signed-in user, e.g. on macOS:

```bash
user=$(echo "show State:/Users/ConsoleUser" | scutil | awk '/Name :/ && $3 != "loginwindow" { print $3 }')
sudo -H -u "$user" hush gateway install claude-desktop https://<gateway>/mcp
```

Or add it to an agent's MCP config yourself:

```json
{
  "mcpServers": {
    "hush": { "command": "hush", "args": ["gateway", "proxy", "https://<gateway>/mcp"] }
  }
}
```

Nothing opens at startup: the browser opens to sign in to the gateway when the
agent first calls one of its tools, i.e. when you ask for something from it.
It keeps a refresh token in your user config folder (`hush/gateways/`). It uses
the system's certificates, so TLS-inspecting proxies trusted by the device work.

### Models through the gateway

Agents that call models through a Hush gateway authenticate with a short-lived
token from your gateway sign-in:

```bash
hush gateway login https://<gateway>/mcp   # once, in the browser
hush gateway token https://<gateway>/mcp   # prints a token; never opens the browser
```

For Claude Code, in `~/.claude/settings.json` (or managed settings):

```json
{
  "apiKeyHelper": "hush gateway token https://<gateway>/mcp",
  "env": {
    "ANTHROPIC_BASE_URL": "https://<gateway>/<provider>",
    "CLAUDE_CODE_API_KEY_HELPER_TTL_MS": "240000"
  }
}
```

## Shell completion

Homebrew installs it. Otherwise, e.g. for bash:

```bash
mkdir -p ~/.local/share/bash-completion/completions
hush completion bash > ~/.local/share/bash-completion/completions/hush
```

`hush completion --help` covers zsh, fish and PowerShell.
