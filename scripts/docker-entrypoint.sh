#!/bin/sh
# Container entrypoint. On first start it builds the demo workspace (fake accounts and the
# bundled fixtures only), then serves the web UI. The compose file publishes the port on
# 127.0.0.1, which is why plain-HTTP cookies are acceptable here and nowhere else.
set -eu
HOME_DIR="${WEBAEGIS_HOME:-/data/demo/.webaegis}"
if [ "${1:-serve}" = "serve" ]; then
  if [ ! -f "$HOME_DIR/webaegis.db" ]; then
    echo "First start: building the demo workspace in $HOME_DIR"
    webaegis --workspace "$HOME_DIR" demo --fixtures /app/fixtures
  fi
  exec webaegis --workspace "$HOME_DIR" serve --host 0.0.0.0 --port 8765 --allow-remote \
    --public-host localhost:8765 --public-host 127.0.0.1:8765 --plain-http-cookie
fi
exec webaegis --workspace "$HOME_DIR" "$@"
