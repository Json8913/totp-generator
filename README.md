# TOTP Generator

[![Tests](https://github.com/Json8913/totp-generator/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/Json8913/totp-generator/actions/workflows/tests.yml)

This Python tool generates and checks six-digit time-based one-time passwords offline. It uses HMAC-SHA1 and keeps secrets in memory.

## Run it

```sh
python3 totp.py new-secret
python3 totp.py code
python3 totp.py check
```

Enter the Base32 secret at the hidden prompt. The check accepts one time step either side by default, rejects non-ASCII codes, and skips time steps before the Unix epoch. Use `--window 0` to check only the current step. Run `python3 gui.py` for the desktop app.

Use a test account while experimenting and keep the secret private.

To generate an enrolment URI for a test account, run `python3 totp.py uri --issuer "Example Service" --account "alex@example.test"`. Keep the URI private.

## Example

The [RFC 6238 test](test_totp.py) expects `287082` at Unix time `59` for the public test secret. Run the tests with:

```sh
python3 -m unittest -v
```

## What I'd improve

Add a countdown for when the current code expires.
