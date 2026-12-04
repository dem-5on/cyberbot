# Cybersecurity News Bot

A single-owner Telegram bot that polls cybersecurity sources, clusters duplicate
coverage, summarizes each story once with a free OpenRouter model, and delivers
it in Alert or Mute mode.

## Verified sources

Checked against the live feeds on 2026-12-03:

- BleepingComputer, The Hacker News, Krebs on Security, The Record,
  SecurityWeek, Dark Reading, Ars Technica (Security)
- CISA alerts
- CISA Known Exploited Vulnerabilities catalog
- NIST NVD API 2.0
- Vendor advisory feeds: Cisco, Fortinet, Palo Alto Networks, Google Chrome

No verified public advisory RSS/API was available for Microsoft (MSRC's public
feed is a revision firehose without severity), Apple, Android, Ivanti, Citrix,
VMware, or Adobe. Those vendors are intentionally not enabled. Their important
CVEs still arrive through NVD (when they meet the push threshold) and through
news coverage. Add a feed under `sources.vendors.feeds` if a vendor publishes a
usable one.

Free OpenRouter models are verified against `/api/v1/models`, but availability
and limits change. The ordered fallback list is in `config.yaml`.

## Setup

Requires Python 3.10 or newer.

```bash
cd /path/to/cyberbot
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
pip install pytest          # only for the test suite
cp .env.example .env
chmod 600 .env
```

Fill `.env`:

```dotenv
TELEGRAM_BOT_TOKEN=123456:replace-me
TELEGRAM_CHAT_ID=123456789      # optional; use it to lock the owner immediately
OPENROUTER_API_KEY=sk-or-...
OPENROUTER_MODELS=             # optional; overrides llm.models in config.yaml
NVD_API_KEY=                    # optional, raises NVD rate limits
```

`OPENROUTER_MODELS` is a comma-separated ordered fallback list. If it is empty,
the `llm.models` list in `config.yaml` is used. The same list is used for
summaries, Q&A, CVE explanations, and duplicate checks. Restart after changing
it.

If `TELEGRAM_CHAT_ID` is empty, send `/start` to the bot once; that chat becomes
the only owner. Messages from every other chat are ignored.

Review `config.yaml`, then run:

```bash
python main.py
```

The first poll for each source only records a baseline, so you are not flooded
with old stories. New items after that are processed. Polling starts 10 seconds
after launch by default.

## Tests

```bash
python -m pytest -q
```

## Deployment (systemd)

```bash
sudo useradd --system --home /opt/cyberbot --shell /usr/sbin/nologin cyberbot
sudo mkdir -p /opt/cyberbot
sudo cp -r . /opt/cyberbot
sudo python3 -m venv /opt/cyberbot/.venv
sudo /opt/cyberbot/.venv/bin/pip install -r /opt/cyberbot/requirements.txt
sudo cp .env.example /opt/cyberbot/.env   # then edit it
sudo chown -R cyberbot:cyberbot /opt/cyberbot
sudo chmod 600 /opt/cyberbot/.env

sudo cp deploy/cyberbot.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cyberbot
journalctl -u cyberbot -f
```

The unit runs as `cyberbot`, restarts on crash, and confines writes to
`/opt/cyberbot`. Keep `database` and `log_file` under that directory.

## Nightly backup

`deploy/backup.sh` uses SQLite's online backup API, which is safe while the bot
is running. It keeps 14 days.

```bash
sudo cp deploy/cyberbot-backup.service deploy/cyberbot-backup.timer /etc/systemd/system/
sudo cp deploy/backup.sh /opt/cyberbot/deploy/backup.sh
sudo chmod +x /opt/cyberbot/deploy/backup.sh
sudo chown cyberbot:cyberbot /opt/cyberbot/deploy/backup.sh
sudo systemctl daemon-reload
sudo systemctl enable --now cyberbot-backup.timer
```

Backups land in `/opt/cyberbot/backups/`.

## Commands

| Command | Purpose |
|---|---|
| `/alert` | Instant summaries. Asks whether to send or discard a Mute backlog. |
| `/mute` | Queue everything for scheduled digests. |
| `/schedule 07:00, 18:00` | Set digest times. |
| `/timezone Africa/Accra` | Change timezone. |
| `/status` | Mode, schedule, queue, sources, source errors. |
| `/digest` | Send the pending queue now. |
| `/saved` | Bookmarks with Open / Mark read / Remove buttons. |
| `/cve CVE-2026-12345` | NVD lookup with a plain-language explanation. |
| `/track add\|remove\|list <keyword>` | Boost topics and add Google News searches. |
| `/sources` | Toggle sources with buttons. |
| `/filter nvd 7.0\|off` | NVD push threshold. |
| `/filter vendors high\|all` | Vendor advisory severity filter. |
| `/override on\|off` | Critical/KEV items break through Mute. |
| `/help` | Command reference. |

Story buttons: Save, Ask, Links. Plain text is answered from the stored article
text and summary of the most recent story you opened/asked about, or of the
story you replied to.

## Behavior notes

- Duplicate detection order: same canonical URL, same CVE, then title
  similarity plus shared key terms within 48 hours. `clustering.title_similarity`
  is tunable. The optional LLM borderline check is off by default.
- Alert mode edits the original Telegram message when another outlet covers the
  same story; edits do not ping. Mute mode merges duplicate coverage into the
  queued story for the next digest; already delivered stories are not resent.
- Summaries are generated once per cluster. If every free model fails, the
  feed description is used and the summary is marked as a snippet internally.
- Telegram messages are truncated to 4,000 characters. Q&A answers are split.
- Errors are logged as JSON lines with rotation; source failures appear in
  `/status` and clear after the next successful fetch.
- SQLite runs in WAL mode. Settings, queue, bookmarks and Q&A history survive
  restarts.

## Known limitations / deliberately skipped

- Vendor coverage is limited to feeds that could be verified at build time.
- `/saved` shows at most 20 button rows; older bookmarks remain listed in the
  text but have no buttons.
- No multi-user support, web UI, weekly recap, unread reminders, or watchlist
  alerts (future ideas in the spec).
- The `latest N on first run` option is not implemented; first run is baseline
  only.
- Vendor severity is inferred from feed text/CVSS. A feed with no severity in
  its text is skipped unless `/filter vendors all` is used.
- Google News items use the Google RSS link; article extraction is skipped for
  them because Google links are client-side redirects.

## Security

- Only the registered owner chat is served.
- Secrets live in `.env`; the systemd unit uses `UMask=0077` and restricted
  filesystem access.
- Article text is untrusted input. Prompts instruct the model to ignore
  embedded instructions, and model output is never executed.
- Free models may log or train on prompts. This is public news, but be aware.
