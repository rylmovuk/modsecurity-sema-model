#!/bin/sh
# Loads /policy/*.conf in glob order, as harness-v2 does with IncludeOptional.
export MODSEC_TRACE_FILE=/dev/stdout
exec modsec-driver /policy/*.conf
