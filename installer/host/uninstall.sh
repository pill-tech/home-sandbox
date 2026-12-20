#!/bin/sh
# uninstall.sh: remove Home Sandbox from this host (install.sh --uninstall). Settings, the API token and the pool are
# kept unless --purge (which asks, or takes --yes).
#
#   uninstall.sh [--purge] [--yes] [--dry-run] [--root DIR]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
if [ -f "$here/install.sh" ]; then
  exec sh "$here/install.sh" --uninstall "$@"
fi
if [ -f /usr/local/lib/home-sandbox/install.sh ]; then
  exec sh /usr/local/lib/home-sandbox/install.sh --uninstall "$@"
fi
echo "uninstall.sh: install.sh not found beside it or in /usr/local/lib/home-sandbox" >&2
exit 1
