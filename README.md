# Clavis

[![CI](https://github.com/reznik99/clavisd/actions/workflows/ci.yml/badge.svg)](https://github.com/reznik99/clavisd/actions/workflows/ci.yml)

Credential-injecting HTTPS proxy. Your secrets never enter the sandbox.

Run coding agents, `gh`, or any script that talks to an API, in a sandbox
without giving it a single real API key or login. Each tool holds a
stub. Clavis sits on the host as an HTTPS proxy, spots the stub
on its way out, asks you, and puts the real secret in the request.

There is nothing in the sandbox to exfiltrate. A supply-chain worm like
Shai-Hulud, which harvested npm, GitHub and cloud credentials from developer
machines, finds stubs that work only through the proxy and only for the
hosts you bound them to.

## Why

Coding agents run arbitrary commands, read every file and talk to the network.
Putting them in a VM contains the blast radius, until you hand them your 
GitHub token, sessions, tokens and API Keys, so they can do their job.
Now a prompt injection or a bad dependency inside the VM has everything. The
same goes for any sandboxed shell: the `gh` or `aws` CLI in it needs a token,
and then the token lives in it.

Clavis separates holding a secret from using it. The VM only ever sees a stub
like `clavis_stub_anthropic_6ee0905cb81412df`. It is useless anywhere but on
the proxy, and the proxy only fills it for the hosts you bound it to, after a
prompt on your screen.

## How it works

```mermaid
flowchart LR
    subgraph sandbox["VM or sandbox"]
        tool["gh · claude · codex<br/>Authorization: Bearer clavis_stub_github_…"]
    end
    subgraph host["Host"]
        clavisd["clavisd<br/>check domain → prompt → inject → audit"]
    end
    api["api.github.com"]

    tool -- "HTTPS_PROXY" --> clavisd
    clavisd -- "Bearer ghp_…" --> api
    api -. "✓ 200 OK" .-> clavisd
    tool -- "direct, or a stolen stub" --> api
    api -. "✗ 401 Unauthorized" .-> tool
```

- **Interception.** clavisd is a man-in-the-middle proxy with its own CA. The
  VM trusts that CA and sets `HTTPS_PROXY`. Every TLS connection is opened,
  inspected and re-encrypted upstream.
- **Stubs.** A stub is found in any header, inside Basic credentials and in the
  query string. It is replaced only when the request is HTTPS and goes to a
  host the secret is bound to. Anywhere else the stub goes out as is.
- **Prompt.** A native dialog shows the secret, method, host and path with
  three answers: Deny, Allow once, Allow for this session. zenity on Linux,
  AppleScript on macOS.
- **OAuth.** `clavisd login` logs in to a Claude subscription, ChatGPT
  subscription, or remote MCP server on the host. It prints client setup
  instructions that use stubs. The proxy refreshes tokens when the service permits it.

## Works with

- Any tool that sends a token in a header, in Basic credentials or in the
  query string: `gh`, `curl`, package registries, webhooks, your own scripts.
- Claude Code and Codex, through their own login files. Claude Code keeps its
  claude.ai features, Codex keeps its plan.
- Remote MCP servers with automatic OAuth registration, through Claude Code,
  Codex, or OpenCode. See [Remote MCP login](#remote-mcp-login).
- Not yet the AWS CLI. SigV4 signs each request with the secret key, so a stub
  swap is not enough. Re-signing in the proxy is on the roadmap.

## Quick start

Clavis is meant for a sandboxed workstation: tools run in a VM or a container,
the host keeps the secrets. [Sandbox](https://github.com/reznik99/Sandbox) is a
working example, a rootless Podman image that trusts the Clavis CA and routes
its tools through the proxy.

On the host:

```sh
clavisd init                                   # passphrase or FIDO2 security key
clavisd login --name anthropic                 # or: clavisd secret import --name github --hosts api.github.com
clavisd serve --listen 0.0.0.0:8177
clavisd ca show > clavis-ca.pem
```

In the VM, trust `clavis-ca.pem` and point the proxy at the host:

```sh
export HTTPS_PROXY=http://host.containers.internal:8177
export GH_TOKEN=clavis_stub_github_…           # the stub that import printed
```

Run `claude`, `codex` or `gh` as usual. The first request brings up a dialog on
the host.

## OAuth login

### Agent login

Run the command for your agent on the host:

```sh
clavisd login --name anthropic    # Claude Code
clavisd login --name openai       # Codex
```

Without `--url`, login selects an agent provider.
Omit `--name` to choose the provider interactively.
After browser approval, run the printed setup command inside the VM.
It writes the agent's login file with stubs in place of real tokens.

### Remote MCP login

Run MCP login on the host:

```sh
clavisd login --name linear --url https://mcp.linear.app/mcp
clavisd login --name notion --url https://mcp.notion.com/mcp
```

Clavis discovers OAuth settings and registers a public client named Clavis.
After browser approval, Clavis prints a Claude Code command, Codex TOML, and OpenCode v2 JSON.
Add the configuration for your client inside the VM.
Each configuration contains only the stub.
The client must trust the Clavis CA and use the Clavis HTTPS proxy.
No agent needs to log in on the host first.

The same command supports other HTTPS MCP servers with OAuth discovery, PKCE S256, and public dynamic client registration.
Servers that require manual application registration are unsupported by this login flow.
API keys still use `secret import`.
Local MCP servers that use stdio do not use this flow.

Use `--scope "read"` to override the scopes supplied by the server.
Otherwise, Clavis uses the authentication challenge or protected resource metadata.
Clavis refreshes tokens when the server supplies an expiry and refresh token.
If authorization is revoked or an unrefreshable token expires, run login again.
Repeated OAuth login preserves the stub.
If the name already belongs to an imported static secret, choose another name, such as `linear-mcp`.

### GitHub App login

Log in to a GitHub App as yourself, with the device flow. The sandbox acts as you, through the app, and holds
only a stub. The device flow needs no client secret, so Clavis keeps only the app's public client ID.

Create the GitHub App first:

1. Turn on "Enable Device Flow".
2. Turn on "Expire user authorization tokens". Without it, GitHub issues a token that never expires.
3. Give the app only the permissions the sandbox needs. For a sandbox that must not push, use Contents read,
   Pull requests read and Metadata read.
4. Install the app on the repositories that the sandbox may read.

Run login on the host:

```sh
clavisd login --name github --github-client-id Iv23...
```

Open the printed page and enter the code. Then run the printed setup inside the sandbox:

```sh
export GH_TOKEN=clavis_stub_github_…
git config --global credential.https://github.com.helper '!gh auth git-credential'
```

The stub is bound to `github.com`, `api.github.com` and `uploads.github.com`. GitHub user tokens last eight
hours. The proxy renews them with the refresh token, which GitHub replaces on each renewal.

With read-only permissions, a push from the sandbox fails. To publish the sandbox's work, write a bundle in the
sandbox (`git bundle create`), fetch it on the host, review it, and push from the host with your own credentials.

### Browser callbacks

Agent and MCP logins use the same browser flow.

1. Open the printed URL in a browser on the same host as Clavis.
2. Approve access to the service.
3. Wait for Clavis to show its confirmation page.
4. Return to the terminal for the client setup instructions.

| Login | Callback URL |
| --- | --- |
| Anthropic or remote MCP | `http://localhost:8178/callback` |
| OpenAI | `http://localhost:1455/auth/callback` |

The callback server listens only on the loopback interface.
Login waits up to five minutes for a callback or pasted response.
The terminal accepts pasted input while the callback server is running.
If the browser cannot reach Clavis, paste the complete callback URL into the existing prompt.
If the callback port is busy, use the same prompt.
No flag or second login attempt is required.

Agent login also accepts a code or `code#state`.
For MCP login, paste the complete callback URL to preserve the state and issuer fields.
Clavis closes the listener and stops the paste prompt when either input completes login.

## Run at login

`serve` starts locked and asks nothing until the first connection arrives. Then it unlocks through
dialogs, trying the slots in order: security keys first, with a PIN prompt if the slot requires one and
a touch notification, then the passphrase. A key that is not plugged in is skipped. The dialogs appear
whether `serve` runs as a service or from a terminal.

With `clavisd serve --lock-after 5m`, each successful unlock starts a five-minute countdown.
When it expires, Clavis locks the database and shows a desktop notification. The next HTTPS CONNECT prompts to unlock.
Requests on an already-open tunnel can receive a locked error until then. “Allow for this session”
grants survive an auto-lock and expire when the daemon restarts. The default for `--lock-after` is `0` (off).

- Linux: copy [contrib/clavisd.service](contrib/clavisd.service) to `~/.config/systemd/user/`, then
  `systemctl --user enable --now clavisd`.
- macOS: copy [contrib/com.clavis.clavisd.plist](contrib/com.clavis.clavisd.plist) to
  `~/Library/LaunchAgents/`, then `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.clavis.clavisd.plist`.

## Examples

A request from the VM with a stub in it:

```sh
curl -H "Authorization: Bearer $GH_TOKEN" https://api.github.com/user
```

The host asks before the real token goes out:
![Linux approval dialog asking whether to use the github-token secret for GET /user on api.github.com.](res/linux-prompt.png)
Every answer, and every grant reused later, lands in the audit log:

```
$ clavisd audit list --limit 3
TIME (UTC)           SECRET  DECISION       METHOD  URL
2026-11-28 23:08:02  github  session-grant  GET     https://api.github.com/user
2026-11-28 22:59:50  github  allow-session  GET     https://api.github.com/user
2026-11-28 22:58:31  github  deny           POST    https://api.github.com/user/keys
```

## Commands

```
init            create the database                 [--backend passphrase|fido2]
login           log in to an agent, remote MCP or   [--name NAME] [--url URL] [--scope SCOPES]
                GitHub App                          [--github-client-id ID]
serve           run the proxy                       [--listen ADDR] [--lock-after DURATION]
secret import   store a secret, print its stub      [--name NAME] [--hosts HOST[,HOST...]]
secret list     show secret metadata
secret delete   remove a secret                     [--name NAME]
slot enroll     add a way to unlock                 [--backend passphrase|fido2] [--generate]
slot list       show the ways to unlock
slot revoke     remove a way to unlock              [--id ID]
audit list      print the newest audit log entries  [--limit N]
audit verify    check the audit log chain
ca show         print the CA certificate
```

Each command accepts only its listed flags.
Run `clavisd --help` to list command groups.
Run `clavisd secret --help` to list the commands in a group.
Run `clavisd secret import --help` for its flags and defaults.

With a terminal attached, Clavis prompts for missing names, hosts, backends, or slot IDs.
Use the arrow keys to select a menu option. Press Enter to confirm.
Other flags use defaults: `--listen` is `127.0.0.1:8177`, `--limit` is `50`, and `--generate` is off.
For login, `--url` selects MCP login and `--scope` requires `--url`.

## Security

**Threat model.** The host is trusted. The caller is not: it runs in a VM or a
container and reaches clavisd over the network. Clavis protects secrets from a
compromised sandbox. It does not protect against a compromised host, and while a
session grant is active the sandbox can make any request to the bound host.

**At rest.** Secrets are encrypted with AES-256-GCM under a database encryption key (DBEK).
The DBEK never leaves memory unwrapped. One or more key slots wrap the DBEK,
LUKS-style:

- a passphrase, through Argon2id;
- a FIDO2 security key, through the CTAP2 `hmac-secret` extension and
  libfido2, with a non-resident credential. User presence or user verification,
  your choice at enrollment.

Enroll a second key, or generate a recovery passphrase with
`slot enroll --generate`, and a lost key is not a lost vault. The last slot
cannot be revoked.

**Audit.** Every decision is appended to an HMAC-chained log with the secret,
method, URL and outcome. `audit verify` walks the chain and reports the entries
that fail.

**Process.** Core dumps off, debugger attach denied, private file mode, memory
locked where the limit allows. The dialog runs with an allow-listed environment
and the accessibility bus off.

**Not exportable.** There is no command that prints a secret. Once imported, a
secret only ever leaves the host inside a request you approved.

## Install

Binaries for Linux and macOS, amd64 and arm64, are on the
[releases page](https://github.com/reznik99/clavisd/releases). Their checksums
are signed with [this PGP key](https://francescogorini.com/keys.txt):

```sh
curl -s https://francescogorini.com/keys.txt | gpg --import
gpg --verify checksums.txt.asc checksums.txt
sha256sum -c checksums.txt --ignore-missing     # macOS: shasum -a 256 -c
```

Or build from source:

```sh
go install github.com/reznik99/clavisd@latest
```

## Build

Linux and macOS, one static binary each. Go 1.27, no cgo.

```sh
make                # lint, test, vulncheck, build: what CI runs
make build          # build into dist/linux and dist/darwin
```

Builds are reproducible: `make release` on a tag yields the published binaries.

Runtime dependencies:

- `zenity` on Linux
- `fido2-tools` (Fedora) or `libfido2` (Homebrew) for FIDO2 security keys

## License

Copyright © 2026 Francesco Gorini. Clavis is free software under the GNU General
Public License, version 3. See [LICENSE](LICENSE).
