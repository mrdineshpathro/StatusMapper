#!/bin/sh
# Example wrapper for cron/systemd. Configure authorized input and scope first.
set -eu
umask 077

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
PROJECT_ROOT=${STATUSMAPPER_HOME:-$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)}
INPUT_FILE=${STATUSMAPPER_INPUT:-approved-urls.txt}
CONFIG_FILE=${STATUSMAPPER_CONFIG:-examples/mapper.toml}
REPORT_DIR=${STATUSMAPPER_REPORT_DIR:-reports}

cd "$PROJECT_ROOT"
mkdir -p "$REPORT_DIR"
TIMESTAMP=$(date -u +%Y%m%dT%H%M%SZ)

set -- \
  --config "$CONFIG_FILE" \
  --input "$INPUT_FILE" \
  --jsonl-output "$REPORT_DIR/scan-$TIMESTAMP.jsonl" \
  --report-json "$REPORT_DIR/scan-$TIMESTAMP-report.json" \
  --quiet \
  --plain-text \
  --hide-url-results \
  --compact-summary

if [ -n "${STATUSMAPPER_PROFILE:-}" ]; then
  set -- "$@" --profile "$STATUSMAPPER_PROFILE"
fi

exec "$PROJECT_ROOT/.venv/bin/http-status-mapper" "$@"
