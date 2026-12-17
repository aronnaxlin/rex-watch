#!/bin/sh
# Offline self-test for rex-watchd (Linux; needs python3 and setsid). No Rex server,
# no network: a fake `rex` replays events, and the webhook stays off (log only).
set -eu
cd "$(dirname "$0")"
d=$(mktemp -d)
pid=""
cleanup() { [ -n "$pid" ] && kill -- "-$pid" 2>/dev/null; rm -rf "$d"; }
trap cleanup EXIT INT TERM

# Sessions: alpha = session:aaaa1111, beta = session:bbbb2222.
# alpha reports done twice (deduped), clears, then reports done again; beta reports done once.
ev() { # $1 session id, $2 block id, $3 inner name, $4 inner payload
  printf '{"type":"session_event","payload":{"session_id":"%s","event":{"type":"block_event","payload":{"block_id":"%s","name":"%s","payload":%s}}}}\n' "$1" "$2" "$3" "$4"
}
rec() { printf '{"record":{"state":"%s","app":"%s","msg":"%s"}}' "$1" "$2" "$3"; }
done_rec() { rec "done" t "$1"; }
{
  ev session:aaaa1111 block:a1 program_status_changed "$(done_rec from-alpha)"
  ev session:aaaa1111 block:a1 program_status_changed "$(done_rec from-alpha)"
  ev session:aaaa1111 block:a1 program_status_removed '{"ids":[""],"reason":"clear"}'
  ev session:aaaa1111 block:a1 program_status_changed "$(done_rec from-alpha)"
  ev session:bbbb2222 block:b1 program_status_changed "$(done_rec from-beta)"
  echo 'not json'
} > "$d/events"

cat > "$d/rex" <<EOF
#!/bin/sh
# Every call must carry --autostart=false so the service never spawns a Rex server.
[ "\$1" = "--autostart=false" ] || { echo "\$*" >> "$d/bad-args"; exit 2; }
case "\$2" in
  ls) [ -e "$d/ls-fail" ] && exit 1; cat "$d/ls.json" ;;
  events) touch "$d/started"
          if [ -n "\${FAKE_EVENTS:-}" ]; then sh "\$FAKE_EVENTS"; else cat "$d/events"; fi
          exec sleep 60 ;;
  *) echo "\$*" >> "$d/bad-args"; exit 2 ;;
esac
EOF
chmod +x "$d/rex"

labels() { # $1 alpha label, $2 beta label
  printf '{"sessions":[{"session_id":"session:aaaa1111","label":"%s"},{"session_id":"session:bbbb2222","label":"%s"}]}\n' "$1" "$2" > "$d/ls.json"
}

count() { if [ -e "$d/log" ]; then grep -c "$1" "$d/log" || true; else echo 0; fi; }

# check NAME SESSIONS ALPHA BETA: run the daemon, wait for the expected counts, then
# allow a moment for extra (wrong) lines before comparing exactly.
check() {
  rm -f "$d/log" "$d/started"
  REX_BIN="$d/rex" REX_WATCH_LOG="$d/log" REX_WEBHOOK_URL="" REX_WATCH_SESSIONS="$2" REX_WATCH_POLICY="" \
    setsid python3 rex-watchd.py >/dev/null 2>&1 &
  pid=$!
  i=0
  while [ $i -lt 50 ]; do
    if [ -e "$d/started" ] && [ "$(count from-alpha)" -ge "$3" ] && [ "$(count from-beta)" -ge "$4" ]; then
      break
    fi
    sleep 0.1; i=$((i + 1))
  done
  sleep 0.5
  kill -- "-$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  pid=""
  a=$(count from-alpha) b=$(count from-beta)
  if [ "$a" = "$3" ] && [ "$b" = "$4" ]; then
    echo "ok   $1"
  else
    echo "FAIL $1: alpha=$a (want $3) beta=$b (want $4)"; exit 1
  fi
}

labels alpha beta
check "no filter, dedup and clear"   ""                        2 1
check "label filter"                 alpha                     2 0
check "full id filter"               session:bbbb2222          0 1
check "id without prefix"            bbbb2222                  0 1
check "label and id together"        "alpha, session:bbbb2222" 2 1
check "unknown label"                nonexistent               0 0
labels dup dup
check "duplicate label matches all"  dup                       2 1
touch "$d/ls-fail"
check "rex ls failure alerts anyway" alpha                     2 1
rm "$d/ls-fail"

# --- REX_WATCH_POLICY: delayed webhooks (stdout shows "<app> <state> -> ...") ---
# With the webhook off, a sent alert prints "-> webhook off"; a delayed one first
# prints "-> pending Ns", and "-> cancelled (...)" if activity on its pane drops it.
lines() { if [ -e "$d/out" ]; then grep -c -- "$1" "$d/out" || true; else echo 0; fi; }
policy_run() { # $1 policy, $2 event script; leaves the daemon running in $pid
  rm -f "$d/out" "$d/log" "$d/started"
  REX_BIN="$d/rex" REX_WATCH_LOG="$d/log" REX_WEBHOOK_URL="" REX_WATCH_SESSIONS="" \
    REX_WATCH_POLICY="$1" FAKE_EVENTS="$2" setsid python3 rex-watchd.py >"$d/out" 2>/dev/null &
  pid=$!
}
policy_stop() { kill -- "-$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; pid=""; }
wait_for() { # $1 pattern, $2 count, $3 limit in tenths of a second
  i=0
  while [ $i -lt "$3" ] && [ "$(lines "$1")" -lt "$2" ]; do sleep 0.1; i=$((i + 1)); done
}
fail() { echo "FAIL $1"; echo "--- daemon stdout:"; cat "$d/out" 2>/dev/null; exit 1; }
# Event-script helper: ev TYPE BLOCK NAME PAYLOAD (session alpha).
# shellcheck disable=SC2016 # expanded later, inside the event script
evdef='ev() { printf '"'"'{"type":"session_event","payload":{"session_id":"session:aaaa1111","event":{"type":"%s","payload":{"block_id":"%s","name":"%s","payload":%s}}}}\n'"'"' "$1" "$2" "$3" "$4"; }'

# 1. done -> working -> done with done=1: the first done is cancelled by working,
#    the final done goes out once, only after its full 1 s quiet period; an
#    identical re-report neither cancels nor restarts the wait. Block p2 reports
#    done and then its process exits (child_exited): that must not cancel it.
{
  echo "$evdef"
  echo "ev block_event block:p1 program_status_changed '$(rec "done" p1 first)'"
  echo "ev block_event block:p2 program_status_changed '$(rec "done" p2 exiting)'"
  echo "ev block_event block:p2 program_status_removed '{\"ids\":[\"\"],\"reason\":\"child_exited\"}'"
  echo "sleep 0.3"
  echo "ev block_event block:p1 program_status_changed '$(rec working p1 again)'"
  echo "sleep 0.3"
  echo "date +%s.%N > '$d/final-at'"
  echo "ev block_event block:p1 program_status_changed '$(rec "done" p1 final)'"
  echo "ev block_event block:p1 program_status_changed '$(rec "done" p1 final)'"
} > "$d/p1.sh"
policy_run done=1 "$d/p1.sh"
wait_for "p1 done -> pending" 2 50
[ "$(lines 'p1 done -> cancelled (superseded by working)')" = 1 ] || fail "first done not cancelled by working"
[ "$(lines 'p1 done -> webhook')" = 0 ] || fail "a p1 done was sent before its quiet period"
wait_for "p1 done -> webhook off" 1 40
sent=$(date +%s.%N); sleep 0.5
policy_stop
[ "$(lines 'p1 done -> webhook off')" = 1 ] || fail "final done sent $(lines 'p1 done -> webhook off') times (want 1)"
[ "$(lines 'p1 done -> pending')" = 2 ] || fail "repeated final done restarted the wait"
awk -v a="$(cat "$d/final-at")" -v b="$sent" 'BEGIN { exit !(b - a >= 0.95) }' || fail "final done sent early"
[ "$(lines 'p2 done -> webhook off')" = 1 ] || fail "process exit cancelled a waiting done"
[ "$(grep -c '"state": "done"' "$d/log")" = 3 ] || fail "log not written at once for each distinct done"
echo "ok   policy: done -> working -> done waits, then sends once"

# 2. done=30: a closed pane sends its waiting done at once; an explicit clear
#    cancels one; error and blocked (default 0) go out immediately.
{
  echo "$evdef"
  echo "ev block_event block:p3 program_status_changed '$(rec "done" p3 x)'"
  echo "ev block_event block:p4 program_status_changed '$(rec "done" p4 x)'"
  echo "sleep 0.3"
  echo "ev block_closed block:p3 '' '{}'"
  echo "ev block_event block:p4 program_status_removed '{\"ids\":[\"\"],\"reason\":\"clear\"}'"
  echo "ev block_event block:p5 program_status_changed '$(rec error p5 x)'"
  echo "ev block_event block:p6 program_status_changed '$(rec blocked p6 x)'"
} > "$d/p2.sh"
policy_run done=30 "$d/p2.sh"
wait_for "-> webhook off" 3 50
sleep 0.5
policy_stop
[ "$(lines 'p3 done -> webhook off')" = 1 ] || fail "closed pane did not send its waiting done"
[ "$(lines 'p4 done -> cancelled (cleared)')" = 1 ] || fail "clear did not cancel a waiting done"
[ "$(lines 'p4 done -> webhook')" = 0 ] || fail "cleared done was sent"
[ "$(lines 'p5 error -> webhook off')" = 1 ] || fail "error not sent at once"
[ "$(lines 'p6 blocked -> webhook off')" = 1 ] || fail "blocked not sent at once"
echo "ok   policy: pane close sends, clear cancels, error/blocked immediate"

[ ! -e "$d/bad-args" ] || { echo "FAIL rex called without --autostart=false: $(cat "$d/bad-args")"; exit 1; }
echo "all checks passed"
