# 🛡️ Log Sentinel
![demo](log_sentinel_screenshot.png)
أداة دفاعية خفيفة تحلل سجلات SSH (`auth.log`) وتكشف الهجمات الشائعة وتربطها بـ **MITRE ATT&CK**.
A lightweight defensive tool that analyzes SSH auth logs and flags attacks mapped to MITRE ATT&CK.

## What it detects
| Detection | Severity | MITRE ATT&CK |
|---|---|---|
| Brute force (N failures / window) | MEDIUM | T1110.001 |
| Password spraying (many usernames, one IP) | HIGH | T1110.003 |
| Success after repeated failures | CRITICAL | T1078 |
| Direct root login | HIGH | T1078.003 |

## Usage
```bash
python3 log_sentinel.py sample_auth.log --year 2026
python3 log_sentinel.py /var/log/auth.log --threshold 10 --window 10 --json
```

## Example output
```
[CRITICAL] POSSIBLE_COMPROMISE | 203.0.113.5 | 2026-12-10 02:14:40
   Login succeeded as 'admin' after 8 failures  ->  T1078 Valid Accounts
```

## Tests
```bash
pip install pytest && pytest
```

## Design notes
- No external dependencies (stdlib only).
- Sliding-window detection, so slow and fast attacks are both caught.
- Sample IPs use documentation ranges (RFC 5737), no real data.

## Roadmap
- [ ] Windows Event ID 4625/4624 support
- [ ] GeoIP enrichment
- [ ] Slack/Telegram alerts
- [ ] Auto-block suggestions (fail2ban rules)
 ## Limitations
- IPv4 only (IPv6 addresses are ignored)
- Parses only "Failed password" and "Accepted" SSH messages
- No support for rotated/compressed logs (.gz)
- Log lines have no year, so use --year
- Tested on a synthetic sample log, not yet on real server logs
- Educational project, not a replacement for tools like fail2ban or a SIEM
## Disclaimer
Defensive use only, on logs you own or are authorized to analyze.
