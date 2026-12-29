# Feed Update Notifier

Lightweight feed update watcher with iOS Bark (`timeSensitive` + `silence`) push notification support.

- All credentials and target feed IDs are loaded strictly from encrypted environment secrets (`BARK_KEY`, `WEREAD_COOKIE`, `MONITOR_TARGETS_JSON`).
- Deduplication state (`state.json` or KV) stores only irreversible 20-char SHA-256 hashes (`seen_hashes`), keeping all feed names and item titles private.

## Mode 1: Compliant GitHub Actions Polling (Active Default)

`.github/workflows/monitor.yml` runs a single short-lived `patrol` job (`timeout-minutes: 5`) every 15 minutes via `python3 wechat_monitor.py --once` (replacing the earlier 22-hour 4-shift relay daemon). It merges and commits `state.json` (`[skip ci]`) only when new hashes or auth-failure changes occur.

## Mode 2: Zero-Git-Commit Serverless Edge Poller (Cloudflare Workers + KV)

Recommended for 3-minute polling with zero Git commits and zero Actions runner consumption:

```sh
cd cloudflare-worker
npx wrangler kv namespace create FEED_STATE   # copy returned id into wrangler.toml
npx wrangler secret put BARK_KEY
npx wrangler secret put WEREAD_COOKIE
npx wrangler secret put MONITOR_TARGETS_JSON
npx wrangler deploy
```

Note: `worker.js` polls `/api/mp/cover` on the `*/3 * * * *` Cron Trigger, renews `wr_skey` using `wr_ql`-aware `/web/login/renewal`, stores only `seen_hashes` in KV, suppresses transient network timeouts from triggering auth alerts, and pushes iOS Bark `silent_pin` notifications.
