# cert-expiry-check

One Python file that reads the TLS certificate from a host and tells you how many days it
has left, so a certificate expires on a calendar instead of on a Monday morning.

It also reads certificate files, so an internal service you cannot reach from your desk
can be checked from its own `.pem` or `.crt`.

Standard library only: no `cryptography`, no `openssl` binary, no dependencies.

## The problem

Expired certificates are the most avoidable outage in IT. Nothing monitors them, because
the monitoring is usually about the application responding, and an expired certificate
still answers the TCP connection.

A daily check that prints the days left, with an exit code, turns it into an alert you can
wire into whatever already sends you mail.

## What it reports

| Status | Meaning | Exit code |
| --- | --- | --- |
| `OK` | More days left than the warning threshold | 0 |
| `WARNING` | Expires within `--warn-days` (default 30) | 2 |
| `CRITICAL` | Expires within `--critical-days` (default 7) | 3 |
| `EXPIRED` | Already expired | 3 |
| `UNREACHABLE` | Connection failed, or the file is not a certificate | 2 |

## Requirements

Python 3.8 or newer. Nothing else.

## Quick start

```bash
# one host
python3 cert_expiry_check.py --target github.com

# a list, one host or host:port per line
python3 cert_expiry_check.py --targets sample-targets.txt

# certificate files on disk
python3 cert_expiry_check.py --cert /etc/ssl/certs/mail.pem --cert /etc/ssl/certs/vpn.pem

# both, with a report for the file server
python3 cert_expiry_check.py --targets sample-targets.txt --cert mail.pem --html certs.html
```

The port defaults to 443, so `--target mail.contoso.local:993` works for IMAP and
`--target vpn.contoso.local:443` for a VPN portal.

## Example output

```
==============================================================================
 Certificate expiry check
==============================================================================
 Time    : 2026-12-28 07:21 UTC
 Thresholds: warning at 30 days, critical at 7 days

   TARGET                         COMMON NAME              EXPIRES         DAYS  STATUS
   github.com:443                 *.github.com             2027-03-26      87.7  OK
   www.google.com:443             www.google.com           2027-02-22      56.1  OK
   /path/to/short.pem             vpn.example.com          2026-12-31       3.0  CRITICAL
   /path/to/long.pem              portal.example.com       2027-07-16     200.0  OK

 Result: 4 target(s) - 1 CRITICAL, 3 OK; exit code 3
```

(The last two rows come from two test certificates generated for this repository's
checks; the first two are real hosts.)

## Options

| Option | Default | Meaning |
| --- | --- | --- |
| `--target HOST[:PORT]` | none | Host to check, repeatable |
| `--targets FILE` | none | File with one target per line, `#` starts a comment |
| `--cert FILE` | none | Certificate file in PEM form, repeatable |
| `--warn-days N` | 30 | Warning threshold |
| `--critical-days N` | 7 | Critical threshold |
| `--timeout SECONDS` | 5 | Connection timeout |
| `--now ISO` | now | Evaluate against a fixed time |
| `--json FILE` | none | Also write a machine readable report |
| `--html FILE` | none | Also write a standalone HTML report |
| `--selftest` | off | Run the built-in checks (24 of them) and exit |

## How it reads a certificate

- The certificate is taken from the TLS handshake with verification switched off. That is
  deliberate: the tool has to report an expired, self-signed or wrong-name certificate,
  and those are exactly the cases where verification fails. It reads the certificate, it
  does not vouch for it.
- The X.509 structure is parsed by a small DER reader in the script (about 60 lines): the
  validity dates and the common name of the subject and issuer. Nothing else is needed for
  an expiry check, so nothing else is parsed.
- `UTCTime` and `GeneralizedTime` are both handled, including the two-digit year rule.
- Days left is a float, so a certificate expiring in twelve hours shows as `0.5` and is
  classified as critical rather than "today, so probably fine".
- `--selftest` runs 24 checks offline: threshold boundaries, the day arithmetic, parsing
  two embedded real certificates, the file path, the error path and the exit codes.

## Putting it on a schedule

Windows Task Scheduler, or cron:

```bash
python3 /opt/cert-expiry-check/cert_expiry_check.py --targets /opt/cert-expiry-check/targets.txt --json /var/log/certs.json
if [ $? -ne 0 ]; then
  mail -s "Certificates: check failed" it@example.com < /var/log/certs.json
fi
```

Nagios/Icinga style: `2` is warning, `3` is critical, so the exit code is the check
result.

## Limitations

- It does not validate the chain, the host name or revocation. A certificate that is valid
  for another name still reports `OK`: this tool answers "when does it expire", not "is it
  correct".
- One certificate per target: the one the server presents for that name. A server with
  many names behind one IP returns the certificate for the name you asked for, which is the
  one users hit.
- `UNREACHABLE` is a warning, not a failure: a DNS blip or a firewall rule should not page
  anyone, but it should be visible.
- A `.pem` file with a chain reports the first certificate in the file, which is normally
  the leaf.

## License

MIT. See `LICENSE`.
