#!/bin/bash
set -euo pipefail
umask 077
root="$HOME/Guard"
[[ -f "$root/.guard-portable" && ! -L "$root" ]]
base="$root/workspace"
bundle="$root/program/opt/guard"
if [[ "${1:-}" == "--maintenance" ]]; then
  export GUARD_PORTABLE_ROOT="$root"
  exec "$bundle/guard-maintain" --if-due
fi
if [[ "${1:-}" == "--remove" ]]; then
  if [[ ! -t 0 && ! -x /usr/bin/zenity ]]; then exec /usr/bin/x-terminal-emulator -e "$root/Guard" --remove; fi
  exec /usr/bin/python3 -I -B "$bundle/uninstall.py" --portable
fi
# Keep WebKit settings and caches in the same private directory.
export GUARD_CONFIG="$base/config.json" GUARD_REQUIRE_MODULES=1
saved_config=${XDG_CONFIG_HOME-}
saved_data=${XDG_DATA_HOME-}
saved_cache=${XDG_CACHE_HOME-}
export XDG_CACHE_HOME="$root/cache" XDG_DATA_HOME="$root/data" XDG_CONFIG_HOME="$root/settings"
mkdir -p "$root"/{cache,data,settings} "$base"/{keys,cases}
exec 9>"$base/.guard-maintenance.lock"
/usr/bin/flock --shared --wait 45 9
if [[ -e "$base/signed-application-updates/selected/state.json" ]]; then
  "$bundle/guard-cli" -command launch-selected-application -update-root "$base/signed-application-updates" -trust-key "$bundle/publisher.pub"
else
  "$bundle/guard"
fi
exec 9>&-
# Retry missed timers after closing. Restore the user's environment.
unset XDG_CACHE_HOME XDG_DATA_HOME XDG_CONFIG_HOME
if [[ -n "$saved_config" ]]; then export XDG_CONFIG_HOME="$saved_config"; fi
if [[ -n "$saved_cache" ]]; then export XDG_CACHE_HOME="$saved_cache"; fi
if [[ -n "$saved_data" ]]; then export XDG_DATA_HOME="$saved_data"; fi
if ! /usr/bin/systemctl --user is-active --quiet guard-portable.timer 2>/dev/null ||
   [[ $(date +%H%M) > 1319 ]]; then
  "$root/Guard" --maintenance >/dev/null 2>&1 || :
fi
