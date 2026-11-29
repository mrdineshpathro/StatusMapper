# Cron example (adapt before use)

This wrapper writes versioned JSON Lines and audit JSON reports; it does not print individual URL rows. It uses `umask 077` to create private output files. Configure an input list and authorized host/path scope before the first run. The bundled `examples/mapper.toml` is illustrative and should be reviewed for your environment.

1. Install the project in a virtual environment at `/srv/statusmapper/.venv`.
2. Copy/edit `examples/mapper.toml`, create `/srv/statusmapper/approved-urls.txt`, and verify the effective configuration:

   ```bash
   cd /srv/statusmapper
   .venv/bin/http-status-mapper --config examples/mapper.toml --show-config
   .venv/bin/http-status-mapper --config examples/mapper.toml \
     --input approved-urls.txt --dry-run --no-banner
   ```

3. Ensure the service account can read the config/input and write only to its report/log directories. Add a cron entry (change user, paths, and schedule):

   ```cron
   15 2 * * * STATUSMAPPER_HOME=/srv/statusmapper STATUSMAPPER_INPUT=approved-urls.txt STATUSMAPPER_CONFIG=examples/mapper.toml STATUSMAPPER_REPORT_DIR=/srv/statusmapper/reports /srv/statusmapper/examples/run-scheduled.sh >> /srv/statusmapper/logs/statusmapper.log 2>&1
   ```

The wrapper uses UTC timestamps for filenames. `--quiet --plain-text --hide-url-results --compact-summary` keeps progress and per-URL rows out of the log; the JSONL artifact contains the redacted rows and a final summary. Exit code `1` indicates request errors or a configured status-policy failure; `2` indicates invalid configuration/input or output failure; `124` is a maximum-duration stop. Alert on nonzero status according to your operations policy.

Retention is not automatic. Review generated files and, when appropriate, run a separate explicit prune command with `--confirm-prune` after selecting the intended directory and age threshold.
