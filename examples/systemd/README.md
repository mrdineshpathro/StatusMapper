# systemd timer example (adapt before use)

These unit files use a dedicated unprivileged `statusmapper` account and the wrapper in `examples/run-scheduled.sh`. Before installation:

1. Install the project and virtual environment under `/srv/statusmapper`.
2. Create a dedicated user/group, prepare `/srv/statusmapper/reports`, and make only the necessary input/config/report paths readable/writable by that account.
3. Review `/srv/statusmapper/examples/mapper.toml`, its allowlist, rate settings, and `/srv/statusmapper/approved-urls.txt`. Run `--show-config` and `--dry-run` as the service account before enabling the timer.
4. Copy `http-status-mapper.service` and `http-status-mapper.timer` to `/etc/systemd/system/`. Adjust paths, account, sandbox `ReadWritePaths`, and schedule for your system.
5. Load and enable the timer:

   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now http-status-mapper.timer
   systemctl list-timers http-status-mapper.timer
   sudo systemctl start http-status-mapper.service  # optional one-time smoke run
   journalctl -u http-status-mapper.service
   ```

The timer is persistent after downtime and adds a randomized delay of up to five minutes. Output goes to the configured report directory with restrictive permissions. The service does not prune reports automatically. A service exit status of `1`, `2`, or `124` should be monitored and handled by your operations policy.
