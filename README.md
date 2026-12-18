# via

Run a command as a service and reach it at its own subdomain, through one Cloudflare Tunnel.

```sh
via grafana grafana-server      # https://grafana.example.com
via docs bun dev                # https://docs.example.com
```

The first argument is the service name and becomes the subdomain. The bare domain shows an index of every service with its status and logs. Each service can be stopped and started from that page, and commands you record for it, such as `git pull`, appear there as buttons. Services keep running after you close the terminal and come back when the machine restarts.

via is the successor to [tsproxy](https://github.com/davidzech27/tsproxy), rebuilt around subdomains: each app has its own origin, so cookies, storage, service workers and root-relative URLs need no special handling.

## Quick start

On macOS, with a domain already on Cloudflare:

```sh
brew install go cloudflared
git clone git@github.com:davidzech27/via.git && cd via
go build -o via .
ln -sf "$(pwd)/via" /opt/homebrew/bin/via    # any folder on your PATH

via setup example.com          # once: tunnel, DNS, background service
via protect you@example.com    # once: Cloudflare login in front of everything

cd ~/some/project
via myapp bun dev              # https://myapp.example.com
via ls                         # what is running
via logs myapp -f              # its output, plus browser console messages
via rm myapp                   # stop it and forget it
```

`https://example.com` lists every service. `bash test/live.sh` checks the whole installation with a temporary service and removes it afterwards.

## Install

Requires macOS or Linux, Go 1.24+ to build, `ps`, and `lsof` (or `ss` on Linux). A real domain also needs [`cloudflared`](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) and a domain on Cloudflare's nameservers.

```sh
go build -o via .
ln -sf "$(pwd)/via" /usr/local/bin/via       # any folder on your PATH
```

Keep the folder where it is: the background service runs the binary from there. To update, run `git pull && go build -o via .` and then `via setup <domain>` again, which restarts the service on the new binary and keeps the existing tunnel and protection.

## Set up

Nothing about the domain is built in; each user connects their own.

```sh
via setup example.com
```

This opens Cloudflare's browser login, creates a tunnel named `via`, points `example.com` and `*.example.com` at it, and installs the daemon as a background service (launchd on macOS, a systemd user unit on Linux). Because of the wildcard record, adding a service later needs no Cloudflare change.

### Protection

Until protection is configured, via answers every request from the tunnel with 403. To configure it:

```sh
via protect you@example.com
```

This asks for a Cloudflare API token (it lists the three permissions the token needs, uses it once, and does not save it), then creates a Cloudflare Access application covering `example.com` and `*.example.com` that admits only that email address. It needs Zero Trust enabled on the Cloudflare account, which is free. Set `CLOUDFLARE_API_TOKEN` to skip the prompt.

Cloudflare then asks visitors to log in with a one-time code sent by email before any request reaches your machine, and via independently verifies the signed Access token on every tunnel request. Access credentials are stripped before requests are forwarded to your apps.

To use an Access application you made yourself, pass its details instead: `via setup example.com --team <team> --aud <application audience tag>`. `--public` turns protection off and exposes everything; avoid it.

### Without a domain

```sh
via setup --local
```

Services are served at `http://<name>.localhost:7180` only. This loopback port is also available alongside a real domain, and it is not behind Access: anything running on your machine can use it.

## Use

```sh
via <name> <command…>     # register and start; prints the address once it answers
via ls
via logs <name> -f
via url <name>
via stop <name>           # stays stopped across restarts until `via start`
via restart <name>
via rm <name>
```

The command is recorded with the working directory and environment of the terminal that registered it. No shell is involved; use `via name sh -c '…'` for shell syntax. Registering an existing name replaces its command.

via finds the port by inspecting the command's process tree, so nothing needs configuring: the command may pick any port, and a new port after a restart is followed automatically. When a command listens on several ports, one serving HTML is preferred; `--port N` chooses explicitly. A command that exits is restarted, waiting 1 second and doubling up to 30.

Logs combine stdout, stderr, and the browser: via injects a small script into HTML pages that forwards `console` output, uncaught errors and unhandled rejections. The last 1,000 entries per service are kept in memory and in `~/.via/logs`.

## Actions

An action is a command recorded for a service. It appears as a button on the index page, so a pull or a migration can be run from a browser.

```sh
via action api pull --restart git pull --ff-only    # a "pull" button; api restarts if the pull succeeds
via action api migrate bun run migrate              # a "migrate" button; api keeps running
via action api                                      # list api's actions
via action api pull                                 # run it now and print its output
via action api pull --rm                            # forget it
```

The command runs in the service's working directory and environment, without a shell, and its output goes to the service's log under the source `action`. Options go before the command. Recording an existing name replaces its command, and registering the service again keeps its actions.

- `--restart` restarts the service only when the command exits 0. A failed command leaves the running service alone, and a stopped service stays stopped.
- A button whose last run failed turns red until the action succeeds or is recorded again.
- One action runs at most once at a time, and is stopped after 10 minutes.
- The index page can only run an action by name. It cannot define or change a command; that takes a terminal on the machine.

## For agents

### MCP

`via mcp` serves the same operations as tools over stdio. In Claude Code:

```sh
claude mcp add via -- via mcp
```

| Tool | What it does |
| --- | --- |
| `via_run` | Register a command and wait until it answers; returns its status, port and addresses. If it crashed, the last log entries are included. |
| `via_list` | Every service with status, port and addresses. |
| `via_logs` | Process output and browser console entries. `after_id` reads only what is new, `sources` filters, and `wait_seconds` blocks until a matching entry arrives. |
| `via_start` / `via_stop` / `via_remove` | Start or restart, stop, or forget a service. |

Every tool declares an output schema and returns structured content. Commands started through `via_run` get the MCP server's environment, and its working directory unless `cwd` is given.

### Command line

Every command is non-interactive, and `--json` gives structured output.

```sh
via web --json bun dev        # waits until the app answers, then prints {"status","url","localUrl","port",…}
via logs web --json -n 100    # one JSON object per line; source is stdout, stderr, browser, action or system
via ls --json
```

- Exit status of `via <name> <command…>`: 0 the service answers, 1 the command crashed (its last output is printed to stderr), 2 it runs but has not opened a port within `--timeout` seconds.

### Either way

- An agent on the same machine should fetch `localUrl`, which needs no login.
- Browser console errors appear in the logs, so an agent can load a page and read what broke without attaching a debugger to a browser.

## Limits

- One machine per domain: the wildcard record sends every subdomain to one tunnel.
- The paths under `/__via/` on each subdomain belong to via.
- The log script is loaded from the page's own origin. A Content-Security-Policy that forbids same-origin scripts blocks it; the app itself is unaffected.
- A process that moves itself out of the command's process group can outlive `via stop`.
- Commands get no terminal: stdin is closed and output is piped.
- The environment recorded with each service is stored in `~/.via/apps.json`, readable only by you. It may contain secrets from your shell.

## Checking an installation

```sh
bash test/live.sh             # automatic checks
bash test/live.sh --browser   # also waits for you to load the test service through the Cloudflare login
```

The script registers one temporary service, checks the local address, log capture, that via refuses requests without a valid login, and that the public addresses send visitors to the Cloudflare login. It then removes the service. Nothing else is changed.

## Removing via

`via rm <name>` removes one service. There is no command that removes the installation; do it by hand, in this order:

1. `via rm` each service.
2. Stop the background service. macOS: `launchctl bootout gui/$(id -u)/com.via.daemon`, then delete `~/Library/LaunchAgents/com.via.daemon.plist`. Linux: `systemctl --user disable --now via`, then delete `~/.config/systemd/user/via.service`.
3. `cloudflared tunnel delete via` (run `cloudflared tunnel cleanup via` first if it reports active connections).
4. In the Cloudflare dashboard, delete the domain's two CNAME records that point at `cfargotunnel.com`: the bare domain and `*`.
5. In the Zero Trust dashboard, delete the Access application named `via`.
6. Delete the API token you created for `via protect`.
7. Delete `~/.via`, the tunnel's credentials file in `~/.cloudflared`, and the link on your PATH.

## Development

```sh
go vet ./... && go test ./...
VIA_HOME=/tmp/via-dev ./via setup --local --no-service && VIA_HOME=/tmp/via-dev ./via daemon
```
