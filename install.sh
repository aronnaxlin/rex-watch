#!/bin/sh
# Install rex-watchd as a systemd user service. Re-running is safe: it
# updates the program and unit but never overwrites your env file or secret.
set -eu
cd "$(dirname "$0")"

config="${XDG_CONFIG_HOME:-$HOME/.config}"
bin="$HOME/.local/bin"
unit_dir="$config/systemd/user"
conf_dir="$config/rex-watch"

command -v rex >/dev/null || echo "warning: 'rex' not found on PATH; set REX_BIN in $conf_dir/env" >&2
command -v python3 >/dev/null || { echo "error: python3 is required" >&2; exit 1; }

install -Dm755 rex-watchd.py "$bin/rex-watchd"
install -Dm644 rex-watch.service "$unit_dir/rex-watch.service"
install -dm700 "$conf_dir"

if [ ! -e "$conf_dir/env" ]; then
  url="" secret_file="$conf_dir/webhook-secret"
  if [ -t 0 ]; then
    printf 'Webhook URL (empty = log only): '; read -r url
    printf 'HMAC secret file [%s]: ' "$secret_file"; read -r ans
    [ -n "$ans" ] && secret_file="$ans"
  fi
  umask 077
  cat > "$conf_dir/env" <<EOT
# rex-watch configuration (systemd EnvironmentFile syntax)
REX_WEBHOOK_URL=$url
REX_WEBHOOK_SECRET_FILE=$secret_file
# REX_WATCH_LOG=$HOME/.local/state/rex-watch/events.log
# REX_BIN=/usr/bin/rex
EOT
  echo "wrote $conf_dir/env"
fi

systemctl --user daemon-reload
cat <<EOT

Installed. Next:
  1. Check $conf_dir/env (webhook URL, secret file path).
  2. Put the secret in its file:  (umask 077; printf '%s' 'YOUR_SECRET' > <secret file>)
  3. Start it:  systemctl --user enable --now rex-watch.service
     Logs:      journalctl --user -u rex-watch -f
EOT
