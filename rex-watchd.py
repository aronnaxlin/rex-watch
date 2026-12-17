#!/usr/bin/env python3
"""rex-watchd: forward Rex program terminal states to a signed webhook.

Streams `rex events --all --json`, picks `program_status_changed` events
whose state is done, error or blocked (OSC 7501), appends each one to a
JSON-lines log and POSTs it to a webhook signed with HMAC-SHA256.
The log is written at once; the webhook may wait out a per-state quiet
period (REX_WATCH_POLICY) and is dropped if the pane shows activity first.
Meant to run as a systemd user service so it outlives any agent session.

Configuration (environment):
  REX_WEBHOOK_URL          webhook endpoint; unset = log only
  REX_WEBHOOK_SECRET_FILE  file holding the HMAC secret (required with URL)
  REX_WATCH_LOG            log file (default $XDG_STATE_HOME/rex-watch/events.log)
  REX_WATCH_SESSIONS       comma-separated session labels or full ids; empty = all
  REX_WATCH_POLICY         per-state webhook delay in seconds, 0 = immediately
                           (default done=300,error=0,blocked=0); see README
  REX_BIN                  rex executable (default: rex on PATH)
"""
import hashlib
import hmac
import json
import math
import os
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid

TERMINAL_STATES = {"done", "error", "blocked"}
WEBHOOK_URL = os.environ.get("REX_WEBHOOK_URL", "")
SECRET_FILE = os.environ.get("REX_WEBHOOK_SECRET_FILE", "")
REX_BIN = os.environ.get("REX_BIN", "rex")
WATCH = {s.strip() for s in os.environ.get("REX_WATCH_SESSIONS", "").split(",") if s.strip()}
STATE_HOME = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
LOG = os.environ.get("REX_WATCH_LOG") or os.path.join(STATE_HOME, "rex-watch", "events.log")
RETRY_DELAYS = (1, 4)  # seconds between attempts on network errors / 429 / 5xx
DEFAULT_POLICY = {"done": 300, "error": 0, "blocked": 0}


def parse_policy(spec):
    """'done=300,error=0' -> ({state: seconds}, [warnings]); unset states keep defaults."""
    policy, warnings = dict(DEFAULT_POLICY), []
    for item in filter(None, (i.strip() for i in spec.split(","))):
        state, _, value = item.partition("=")
        state = state.strip()
        try:
            seconds = float(value)
        except ValueError:
            seconds = -1
        if state not in TERMINAL_STATES or not (math.isfinite(seconds) and seconds >= 0):
            warnings.append(f"ignoring REX_WATCH_POLICY item {item!r}")
            continue
        policy[state] = seconds
    return policy, warnings


POLICY, POLICY_WARNINGS = parse_policy(os.environ.get("REX_WATCH_POLICY", ""))

# Delayed webhooks waiting out their quiet period, keyed by block id. They live
# only in memory: a daemon restart (or crash, or stop) drops them unsent, while
# their log lines are already written. Accepted: the log keeps the record, and
# persisting timers would add state files for a rare case.
pending = {}  # block_id -> threading.Timer
pending_lock = threading.Lock()


def log(*args):
    print(*args, file=sys.stderr, flush=True)


def session_label(session_id):
    """Current label of a session, or None if Rex can't be asked."""
    try:
        r = subprocess.run([REX_BIN, "--autostart=false", "ls", "--json"],
                           capture_output=True, text=True, timeout=10)
        for s in json.loads(r.stdout).get("sessions", []):
            if s.get("session_id") == session_id:
                return s.get("label", "")
        return ""
    except (OSError, ValueError, AttributeError, subprocess.SubprocessError) as e:
        log("cannot read session labels:", e)
        return None


def watched(session_id):
    if not WATCH:
        return True
    if session_id in WATCH or session_id.split(":", 1)[-1] in WATCH:
        return True
    # Look the label up at alert time: labels may repeat, change, or belong to
    # sessions created after startup. If Rex can't answer, alert anyway.
    label = session_label(session_id)
    return label is None or label in WATCH


def load_secret():
    # Read on every send so the secret can be rotated without a restart.
    try:
        with open(SECRET_FILE) as f:
            return f.read().strip()
    except OSError:
        return ""


def send_webhook(data):
    if not WEBHOOK_URL:
        return "webhook off"
    secret = load_secret()
    if not secret:
        return "webhook skipped: no secret"
    # OpenBot reads only `data`; top-level fields besides `type` are dropped.
    body = json.dumps({"type": "agent_status", "data": data}, ensure_ascii=False).encode()
    delivery_id = str(uuid.uuid4())  # same id on retries so the receiver can dedupe
    for attempt in range(len(RETRY_DELAYS) + 1):
        ts = str(int(time.time()))
        mac = hmac.new(secret.encode(), b"%s.%s.%s" % (ts.encode(), delivery_id.encode(), body),
                       hashlib.sha256).hexdigest()
        req = urllib.request.Request(WEBHOOK_URL, data=body, method="POST", headers={
            "Content-Type": "application/json",
            "x-openbot-timestamp": ts,
            "x-openbot-delivery-id": delivery_id,
            "x-openbot-signature": "sha256=" + mac,
        })
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return f"webhook {resp.status}"
        except urllib.error.HTTPError as e:
            result = f"webhook {e.code}"
            if e.code != 429 and e.code < 500:
                return result
        except (urllib.error.URLError, OSError) as e:
            result = f"webhook error: {e}"
        if attempt < len(RETRY_DELAYS):
            time.sleep(RETRY_DELAYS[attempt])
    return result


def as_dict(v):
    return v if isinstance(v, dict) else {}


def parse(line):
    """Return (name, block_id, payload, session_id) for a program_status_* or
    block_closed event, else None."""
    try:
        evt = json.loads(line)
    except ValueError:
        return None
    outer = as_dict(evt.get("payload")) if isinstance(evt, dict) else {}
    event = as_dict(outer.get("event"))
    inner = as_dict(event.get("payload"))
    if event.get("type") == "block_closed":  # pane closed: no payload of interest
        return "block_closed", str(inner.get("block_id", "")), {}, str(outer.get("session_id", ""))
    name = inner.get("name")
    if name not in ("program_status_changed", "program_status_removed"):
        return None
    return name, str(inner.get("block_id", "")), as_dict(inner.get("payload")), \
        str(outer.get("session_id", ""))


def handle(line, last_seen):
    if "program_status_" not in line and "block_closed" not in line:
        return
    parsed = parse(line)
    if not parsed:
        return
    name, block_id, payload, session_id = parsed
    if name == "block_closed":
        # The pane is gone, so nothing can follow: a delayed state is final now.
        last_seen.pop(block_id, None)
        flush_pending(block_id, "pane closed")
        return
    if name == "program_status_removed":  # status cleared: next report is new again
        last_seen.pop(block_id, None)
        # Only an explicit clear from the program is activity. Rex also removes
        # records on process exit (child_exited, which never drops done/error),
        # on a terminal reset (RIS) and on record eviction; none of these say
        # the task went on, so a waiting done keeps waiting.
        if payload.get("reason") == "clear":
            cancel_pending(block_id, "cleared")
        return
    rec = as_dict(payload.get("record"))
    state = str(rec.get("state", ""))
    key = (state, rec.get("kind"), rec.get("msg"))
    # Programs may re-report the same record; forward only real changes per block.
    # An identical re-report is not activity, so it neither cancels nor restarts a wait.
    if last_seen.get(block_id) == key:
        return
    last_seen[block_id] = key
    # Any real change on the block (working again, another terminal state) means
    # the earlier state was not the end of the task: drop its delayed webhook.
    cancel_pending(block_id, "superseded by " + (state or "?"))
    if state not in TERMINAL_STATES or not watched(session_id):
        return
    out = {
        "session": session_id,
        "block": block_id,
        "app": rec.get("app") or rec.get("effective_app") or "?",
        "state": state,
        "kind": rec.get("kind", ""),
        "msg": rec.get("msg", ""),  # Rex delivers msg already base64-decoded
        "ts": rec.get("updated_at") or time.strftime("%Y-%m-%dT%H:%M:%S%z"),
    }
    try:
        with open(LOG, "a") as f:
            f.write(json.dumps(out, ensure_ascii=False) + "\n")
    except OSError as e:
        log("log write failed:", e)
    delay = POLICY.get(state, 0)
    if delay <= 0:
        print(f"{out['app']} {state} -> {send_webhook(out)}", flush=True)
        return
    timer = threading.Timer(delay, fire_pending, (block_id, out))
    timer.daemon = True  # pending sends die with the process; see `pending`
    with pending_lock:
        pending[block_id] = timer
    timer.start()
    print(f"{out['app']} {state} -> pending {delay:g}s", flush=True)


def cancel_pending(block_id, why):
    with pending_lock:
        timer = pending.pop(block_id, None)
    if timer:
        timer.cancel()
        out = timer.args[1]
        print(f"{out['app']} {out['state']} -> cancelled ({why})", flush=True)


def fire_pending(block_id, out):
    with pending_lock:
        timer = pending.get(block_id)
        # A cancel that raced with this timer already replaced or removed the entry.
        if timer is None or timer.args[1] is not out:
            return
        del pending[block_id]
    print(f"{out['app']} {out['state']} -> {send_webhook(out)}", flush=True)


def flush_pending(block_id, why):
    """Send a block's delayed webhook now instead of at the end of its wait."""
    with pending_lock:
        timer = pending.pop(block_id, None)
    if timer:
        timer.cancel()
        out = timer.args[1]
        log(f"{out['app']} {out['state']}: sending early ({why})")
        # Send off the reader thread: retries may take ~35 s.
        threading.Thread(target=lambda: print(
            f"{out['app']} {out['state']} -> {send_webhook(out)}", flush=True), daemon=True).start()


def main():
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    if WATCH:
        log("watching only sessions:", ", ".join(sorted(WATCH)))
    for w in POLICY_WARNINGS:
        log("warning:", w)
    log("policy:", ", ".join(f"{k}={v:g}s" for k, v in sorted(POLICY.items())))
    if WEBHOOK_URL and not load_secret():
        log(f"warning: REX_WEBHOOK_URL set but no secret readable from {SECRET_FILE!r}")
    while True:
        # Reset per connection: events missed while down are unknown. Pending
        # webhooks are kept; nothing seen says their task resumed.
        last_seen = {}
        proc = None
        try:
            # --autostart=false: never spawn a Rex server inside this service's cgroup.
            proc = subprocess.Popen([REX_BIN, "--autostart=false", "events", "--all", "--json"],
                                    stdout=subprocess.PIPE, text=True)
            for line in proc.stdout:
                try:
                    handle(line, last_seen)
                except Exception as e:  # one bad event must not drop the stream
                    log("event handling failed:", e)
        except OSError as e:
            log("cannot start rex events:", e)
        finally:
            if proc:
                proc.kill()
                proc.wait()
        log("event stream ended; reconnecting in 2s")
        time.sleep(2)


if __name__ == "__main__":
    main()
