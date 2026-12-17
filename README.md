# rex-watch

Forward coding-agent terminal states from the [Rex](https://www.superlogical.com/rex/) terminal multiplexer to a signed webhook.

Programs running in a Rex pane (Claude Code, Codex, your own scripts) report their status with
[OSC 7501](https://www.superlogical.com/rex/docs/build/program-status). Rex shows these states in its
UI, but as of Rex 1.0 it does not push them anywhere outside the terminal (mobile push is listed as future work).
`rex-watchd` closes that gap. It follows the Rex event stream and, for every `done`, `error` or `blocked`
report from any pane:

1. appends a JSON line to a log file, and
2. POSTs an HMAC-SHA256 signed webhook, so a bot or assistant can tell you. By default `done` waits
   for 5 quiet minutes first, so the end of each agent turn does not page you
   (see [Alert timing](#alert-timing-rex_watch_policy)).

## Why a separate daemon

- **It has to outlive agent sessions.** A watcher started inside an agent session dies when that session
  restarts, and it leaves no trace. The Rex event stream is live only and is not replayed, so any event
  sent while no watcher is running is lost for good. A systemd user service with `Restart=always`
  avoids this.
- **It covers every pane, not just one agent.** Agent-specific hooks (such as Claude Code `Stop` hooks)
  only cover that agent. OSC 7501 covers anything that speaks it.
- **It has no dependencies.** It is one Python 3 file that uses only the standard library.

## Install

```sh
./install.sh                                  # installs ~/.local/bin/rex-watchd and the user unit, asks for the URL
(umask 077; printf '%s' 'YOUR_SECRET' > ~/.config/rex-watch/webhook-secret)
systemctl --user enable --now rex-watch.service
```

Requirements: Linux with systemd, `python3` (3.8+), and `rex` on `PATH` (or set `REX_BIN`).

## Test

Run this in any Rex pane:

```sh
printf '\033]7501;state=done:app=test:msg=%s\033\\' "$(printf '%s' hello | base64)"
```

Then check `journalctl --user -u rex-watch -n 5` and `~/.local/state/rex-watch/events.log`.
With the default policy the journal shows `test done -> pending 300s` and, five minutes later,
`test done -> webhook 2xx`. Use `state=error` instead of `state=done` to see the webhook at once.

To check the daemon itself without Rex or a network, run `./test.sh`. It replays fake events through a stub `rex`.

## Configuration

Settings are read from the environment. The unit loads them from `~/.config/rex-watch/env`.

| Variable | Default | Meaning |
|---|---|---|
| `REX_WEBHOOK_URL` | *(unset: log only)* | Webhook endpoint |
| `REX_WEBHOOK_SECRET_FILE` | `~/.config/rex-watch/webhook-secret` | File holding the HMAC secret. Keep it mode 600. It is re-read on every send. |
| `REX_WATCH_LOG` | `$XDG_STATE_HOME/rex-watch/events.log` | JSON-lines event log |
| `REX_WATCH_SESSIONS` | *(unset: all sessions)* | Comma-separated session labels or full ids; other sessions are ignored |
| `REX_WATCH_POLICY` | `done=300,error=0,blocked=0` | Seconds a state must stay quiet before its webhook is sent; `0` = at once. See below. |
| `REX_BIN` | `rex` | Path to the Rex CLI |

## Watching specific sessions

By default every pane is watched. Set `REX_WATCH_SESSIONS` to a comma-separated list of
session labels or ids to forward only their states:

```sh
# in ~/.config/rex-watch/env
REX_WATCH_SESSIONS=build,session:01a2836a-0000-7000-8000-000000000000
```

One watcher stays on the global stream either way; the filter is applied per alert.
Ids must be full (with or without the `session:` prefix); short ID suffixes are not matched.
Labels are looked up with `rex ls` when an alert fires, so sessions created or renamed later
are picked up, and every session sharing a label matches. If `rex ls` fails, the alert is
sent anyway: a missed alert costs more than an extra one.

## Alert timing (`REX_WATCH_POLICY`)

Coding agents report `done` at the end of every turn, not only when the whole task is finished.
OSC 7501 has no way to tell the two apart, so a webhook per `done` would wake whoever reads the
alerts many times per task. `REX_WATCH_POLICY` sets, per state, how long the pane must stay quiet
before the webhook goes out:

```sh
# in ~/.config/rex-watch/env
REX_WATCH_POLICY=done=300,error=0,blocked=0
```

Values are seconds (fractions allowed); `0` sends at once. States you leave out keep their
defaults, and invalid items are ignored with a warning in the journal.

| State | Default | Why |
|---|---|---|
| `blocked` | `0` | The agent waits for you (permission, question, login). Every minute of delay is a minute of idle agent. |
| `error` | `0` | The program says it failed and stopped. Rare, and worth knowing now. |
| `done` | `300` | Usually just the end of a turn. Five quiet minutes is a good sign the task is really finished, and short enough to still be timely. |

While a webhook waits, any new report on the same pane cancels it: `working`, `idle`, another
terminal state, or the program clearing its status. A later `done` starts a new wait, so the
final `done` of a task is still sent. A repeat of the exact same report is not activity and does
not restart the wait. Some things do not cancel a waiting `done`:

- **The process exits.** The protocol keeps `done` and `error` records after their process ends,
  so exit is not a sign that the task went on.
- **The pane closes.** Nothing more can come from it, so the waiting webhook is sent right away.

The log line is always written at once; only the webhook waits. Waiting webhooks live in memory,
so restarting or stopping the daemon drops them. The log still has the record.

## Webhook format

```
POST $REX_WEBHOOK_URL
Content-Type: application/json
x-openbot-timestamp:   <unix seconds>
x-openbot-delivery-id: <uuid, the same on retries>
x-openbot-signature:   sha256=<hex HMAC-SHA256(secret, "<timestamp>.<delivery-id>.<body>")>

{"type":"agent_status","data":{"session":"session:…","block":"block:…","app":"claude",
 "state":"blocked","kind":"permission","msg":"…","ts":"2026-…"}}
```

The header names follow the OpenBot signal webhook convention. Any receiver can check the signature by
recomputing the HMAC over the raw body. `msg` is plain text, because Rex has already decoded the OSC 7501
base64. Network errors, HTTP 429 and HTTP 5xx are retried twice. When a pane reports the same state, kind
and message again, only the first report is forwarded.

## The systemd unit

`rex-watch.service` is a **user** unit (`~/.config/systemd/user/`):

- `ExecStart=%h/.local/bin/rex-watchd` runs `rex --autostart=false events --all --json`.
  - `--all` is required, because without it the stream has no `program_status_changed` events.
  - `--autostart=false` stops the watcher from starting a Rex server inside its own cgroup. Such a server
    would be killed, along with all your terminals, whenever the watcher restarts.
- `Restart=always` and `RestartSec=3` restart the process if it crashes. The daemon also reconnects by
  itself every 2 s if the event stream drops, for example when the Rex server restarts.
- `After=rex.service` orders startup after a Rex server that runs as a user service.
- `EnvironmentFile=-%E/rex-watch/env` holds the configuration, so the unit itself contains no URLs or secrets.

## License

MIT, see [LICENSE](LICENSE).
