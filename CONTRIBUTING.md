# Contributing

Bug reports, ideas and pull requests are welcome.

```console
git clone https://github.com/marufyunus/bridgewhisper
cd bridgewhisper
python3 -m venv .venv && . .venv/bin/activate
pip install pytest ruff mypy
ruff check . && ruff format --check . && mypy
sudo .venv/bin/python -m pytest
```

A few ground rules:

- The kernel tests build real bridges in a private network namespace, so they need root. They
  never touch your own network. Without root they are skipped.
- `bridgewhisper.py` stays one file without dependencies, so that it installs anywhere.
- Add a test for every behaviour you change.
- Never commit real hostnames, addresses, tokens or captures from a live site.
  Use the documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `2001:db8::/32`).
- Submit only work you have the right to license under Apache 2.0.
