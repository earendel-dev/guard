#!/usr/bin/env bash
# Native local build only. No network, dependency installation or device access.
set -euo pipefail
umask 077
# WSLg can expose an EGL device without usable DRI3 acceleration.
if [[ -n "${WSL_INTEROP:-}" || -n "${WSL_DISTRO_NAME:-}" ]]; then
    export LIBGL_ALWAYS_SOFTWARE=1
    export WEBKIT_DISABLE_DMABUF_RENDERER=1
    export WEBKIT_DISABLE_COMPOSITING_MODE=1
fi
bundle="$(cd -- "$(dirname -- "$0")" && pwd)"
if [[ -z "${GUARD_CONFIG:-}" && -z "${PRESSGUARD_CONFIG:-}" ]]; then
    GUARD_CONFIG="$("$bundle/guard-cli" -command init-workspace)"
    export GUARD_CONFIG
fi
if [[ -n "${GUARD_APPLICATION_UPDATE_ROOT:-}${GUARD_APPLICATION_TRUST_KEY:-}" ]]; then
    exec "$bundle/guard-cli" -command launch-selected-application \
        -update-root "${GUARD_APPLICATION_UPDATE_ROOT:?Set the private application update directory}" \
        -trust-key "${GUARD_APPLICATION_TRUST_KEY:?Set the reviewed application publisher key file}"
fi
exec "$bundle/guard"
