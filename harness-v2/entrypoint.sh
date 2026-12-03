#!/bin/sh
set -e
export MODSEC_DEBUG_LEVEL="${MODSEC_DEBUG_LEVEL:-9}"
python3 /opt/replay/replay_backend.py &
exec httpd -DFOREGROUND
