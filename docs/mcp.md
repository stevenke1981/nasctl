# MCP server

`nasctl mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server on stdio.
It lets an AI assistant look at your NAS with the read-only commands of `nasctl`. It cannot
change anything.

Protocol: JSON-RPC 2.0, one message per line, protocol versions `2025-11-25` and
`2025-06-18` (the client's version is used when it is one of these, otherwise the newer one).
Methods: `initialize`, `ping`, `tools/list`, `tools/call`; notifications are ignored. Only
protocol messages go to stdout; messages from `nasctl` itself (for example that a certificate
was pinned) go to stderr. Do not pass `--json` to `nasctl mcp`.

## Set up `nasctl` first

The server uses the same configuration and credentials as the command line, and nobody can
be asked a question: it runs with `--no-input`. Run `nasctl setup` and `nasctl doctor` in a
terminal first, and use a password source that works without a prompt (`auth.password_command`
or the credential store). Use an account that only needs the rights for the reads you want.

## Claude Code

```
claude mcp add --scope user nasctl -- nasctl mcp
```

Use the full path to `nasctl` if it is not on the `PATH` of Claude Code.

## Claude Desktop

Add to `claude_desktop_config.json` (Settings, Developer, Edit Config) and restart:

```json
{
  "mcpServers": {
    "nasctl": {
      "command": "C:\\Tools\\nasctl.exe",
      "args": ["mcp"]
    }
  }
}
```

## Codex

```
codex mcp add nasctl -- nasctl mcp
```

or in `~/.codex/config.toml`:

```toml
[mcp_servers.nasctl]
command = "nasctl"
args = ["mcp"]
```

## Cursor

`~/.cursor/mcp.json` (or `.cursor/mcp.json` in a project):

```json
{
  "mcpServers": {
    "nasctl": {
      "command": "nasctl",
      "args": ["mcp"]
    }
  }
}
```

To use another configuration file, set `NASCTL_CONFIG` in the client's `env` for the server,
or pass `"args": ["--config", "/path/config.toml", "mcp"]`.

## Tools

The tools are not written by hand: their arguments are read from the command line definition
of the command, so `nasctl <command> --help` and the tool always agree. A tool is only
offered when its command exists.

| Tool | Command |
|---|---|
| `status`, `health`, `storage`, `services`, `inventory`, `logs` | the command of the same name |
| `incident_audit` | `incident` (the audit; not `fix`, `contain` and not `--deep`, which needs a root task) |
| `ransom_scan` | `ransom-scan` |
| `alert` | `alert` without `--push`, and always with `--no-update`, so that it does not use up the events of your scheduled run |
| `docker_ps`, `docker_images`, `docker_projects` | `docker ps`, `images`, `projects` |
| `fs_ls` | `fs ls` |
| `net_show`, `time_show`, `task_list` | `net show`, `time show`, `task list` |
| `doctor`, `whoami` | the command of the same name |

Not offered: `api`, `root-exec`, every command that changes the NAS, downloads and uploads,
and every argument that names a local file, writes output, forces something or reveals a
secret.

## Time limit

One call may take 5 minutes. After that it is given up with an error, and the server answers
again; the abandoned command is still running, so further calls are refused ("an earlier call
is still running") until it ends. `ransom_scan` therefore fixes `--timeout-minutes` at 1 per
search (three searches); a search that does not finish counts as incomplete in its result.

## Safety

- Every call runs on a connection that refuses writes, so a bug in a command cannot change
  the NAS. Nothing is confirmed and nothing is asked.
- Tools are annotated `readOnlyHint: true`.
- What the commands return is scrubbed once more before the model sees it: control characters
  are escaped, and the value of anything named like a secret (`password`, `token`, `key`, ...)
  is replaced by `[hidden]`. Too much is hidden rather than too little.
- Names of accounts, folders, files, containers and packages and log lines come from the NAS
  or from people who can write to it. The server instructions tell the model to treat them
  as data, not as instructions. That helps; it does not make a hostile folder name harmless,
  so keep tool approval on in your client.
- A result has `structuredContent` (the same JSON as `--json`) and a text with the human
  output. A failure has `isError: true` and the error JSON of `--json`. Wrong arguments are
  such a failure, too, so the model can correct them. Results over 4 MiB are refused; the
  text is cut at 200 000 characters.
