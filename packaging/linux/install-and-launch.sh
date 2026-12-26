#!/bin/bash
set -euo pipefail
umask 077
trap 'if [[ -t 0 ]]; then read -r -p "Press Enter to close. " ignored || true; fi' ERR
export PATH=/usr/bin:/bin
cd -- "$(dirname -- "$0")"
if [[ ! -t 0 && -x /usr/bin/x-terminal-emulator ]]; then
    exec /usr/bin/x-terminal-emulator -e /bin/bash "$PWD/Install Guard.sh"
fi
if [[ $EUID == 0 ]]; then echo 'Run as your regular desktop user.'; exit 1; fi
/usr/bin/python3 -I -B ./install-guard.py "$PWD" --publisher-fingerprint @FINGERPRINT@ --install --portable
exec "$HOME/Guard/Guard"
