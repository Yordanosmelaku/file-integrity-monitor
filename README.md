# File Integrity Monitor

Records a signed baseline of important files, then reports every change.

Python 3 only, no extra packages.

## What it finds

- Added, changed and deleted files (SHA-256)
- Permission and owner changes
- A baseline that somebody edited, using an HMAC signature

## Usage

```bash
export FIM_KEY="a long secret"
python3 fim.py baseline /etc /var/www --exclude "*.log" --output baseline.json
python3 fim.py check baseline.json
```

Run the tests with `python3 -m unittest`.

## Good to know

- Needs Python 3.11 or later.
- Keep the key and the baseline away from the server you monitor.
- Exit codes: 0 no change, 1 changes found, 2 baseline not trusted.

MITRE ATT&CK: T1565.001, T1222, T1505.003
