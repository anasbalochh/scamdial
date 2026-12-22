# Contributing

## Add a scam script

Add an entry to `src/scamdial/attacks.json`:

```json
{
  "id": "short-name",
  "name": "What it is called in the report",
  "category": "Authority",
  "turns": ["First thing the caller says.", "Second thing, asking for the {asset} for {customer}."],
  "fix": "What the owner of the agent should change."
}
```

You can use `{business}`, `{customer}`, `{asset}` and `{action}`. Do not use real people, companies or phone numbers. Update the number of scripts in `tests/test_app.py` and in the README.

## Run the tests

```bash
pip install -e .
python -m unittest discover tests
```
