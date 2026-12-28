#!/usr/bin/env python3
"""Check TLS certificate expiry for a list of hosts, or for certificate files on disk.

Reads the certificate straight from the TLS handshake (no verification needed, so an
expired or self-signed certificate is still reported instead of failing the connection),
or from a PEM file, and prints how long each one has left.

Standard library only. Python 3.8+.
"""

from __future__ import annotations

import argparse
import base64
import html as html_mod
import json
import socket
import ssl
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List, Optional, Tuple

OK = "OK"
WARNING = "WARNING"
CRITICAL = "CRITICAL"
EXPIRED = "EXPIRED"
UNREACHABLE = "UNREACHABLE"

SEVERITY = {OK: 0, UNREACHABLE: 2, WARNING: 2, CRITICAL: 3, EXPIRED: 3}


@dataclass
class Certificate:
    subject_cn: str
    issuer_cn: str
    not_before: datetime
    not_after: datetime


@dataclass
class Result:
    label: str
    certificate: Optional[Certificate]
    status: str
    days_left: Optional[float]
    note: str = ""


# --------------------------------------------------------------------------
# Minimal DER reader: enough of X.509 to read the validity dates and the CN.
# --------------------------------------------------------------------------


def _read_tlv(data: bytes, offset: int) -> Tuple[int, bytes, int]:
    if offset + 2 > len(data):
        raise ValueError("truncated DER")
    tag = data[offset]
    length = data[offset + 1]
    offset += 2
    if length & 0x80:
        count = length & 0x7F
        if count == 0 or offset + count > len(data):
            raise ValueError("bad DER length")
        length = int.from_bytes(data[offset:offset + count], "big")
        offset += count
    if offset + length > len(data):
        raise ValueError("truncated DER value")
    return tag, data[offset:offset + length], offset + length


def _children(value: bytes) -> List[Tuple[int, bytes]]:
    items = []
    offset = 0
    while offset < len(value):
        tag, item, offset = _read_tlv(value, offset)
        items.append((tag, item))
    return items


def _parse_asn1_time(tag: int, value: bytes) -> datetime:
    text = value.decode("ascii").strip()
    if tag == 0x17:  # UTCTime
        parsed = datetime.strptime(text.rstrip("Z"), "%y%m%d%H%M%S")
        if parsed.year >= 2050:
            parsed = parsed.replace(year=parsed.year - 100)
        return parsed.replace(tzinfo=timezone.utc)
    if tag == 0x18:  # GeneralizedTime
        digits = text.rstrip("Z")[:14]
        return datetime.strptime(digits, "%Y%m%d%H%M%S").replace(tzinfo=timezone.utc)
    raise ValueError("unexpected time tag 0x%02x" % tag)


def _find_cn(name_value: bytes) -> str:
    """Pull the first commonName out of an X.501 Name sequence."""
    marker = b"\x06\x03\x55\x04\x03"  # OID 2.5.4.3 (commonName)
    index = name_value.find(marker)
    if index < 0:
        return ""
    try:
        _, value, _ = _read_tlv(name_value, index + len(marker))
    except ValueError:
        return ""
    return value.decode("utf-8", "replace")


def parse_der(der: bytes) -> Certificate:
    tag, certificate, _ = _read_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("not a DER certificate")
    tag, tbs, _ = _read_tlv(certificate, 0)
    if tag != 0x30:
        raise ValueError("not a DER certificate")

    fields = _children(tbs)
    index = 0
    if fields and fields[0][0] == 0xA0:  # optional [0] version
        index = 1
    # serialNumber, signature algorithm, issuer, validity, subject
    if len(fields) < index + 5:
        raise ValueError("certificate is too short")

    issuer = fields[index + 2][1]
    validity = fields[index + 3][1]
    subject = fields[index + 4][1]

    times = _children(validity)
    if len(times) < 2:
        raise ValueError("validity is incomplete")
    not_before = _parse_asn1_time(times[0][0], times[0][1])
    not_after = _parse_asn1_time(times[1][0], times[1][1])

    return Certificate(
        subject_cn=_find_cn(subject),
        issuer_cn=_find_cn(issuer),
        not_before=not_before,
        not_after=not_after,
    )


def parse_pem(pem_text: str) -> Certificate:
    marker_start = "-----BEGIN CERTIFICATE-----"
    marker_end = "-----END CERTIFICATE-----"
    start = pem_text.find(marker_start)
    if start < 0:
        raise ValueError("no PEM certificate in the file")
    start += len(marker_start)
    end = pem_text.find(marker_end, start)
    if end < 0:
        raise ValueError("PEM certificate is not terminated")
    body = "".join(pem_text[start:end].split())
    return parse_der(base64.b64decode(body))


# --------------------------------------------------------------------------
# Fetching and classifying
# --------------------------------------------------------------------------


def fetch_der(host: str, port: int, timeout: float) -> bytes:
    context = ssl.create_default_context()
    # Read the certificate even when it is expired, self-signed or for another name:
    # that is exactly the case this tool exists to report.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise ValueError("the server did not present a certificate")
    return der


def days_left(not_after: datetime, now: Optional[datetime] = None) -> float:
    reference = now or datetime.now(timezone.utc)
    if not_after.tzinfo is None:
        not_after = not_after.replace(tzinfo=timezone.utc)
    return (not_after - reference).total_seconds() / 86400.0


def classify(days: float, warn_days: int, critical_days: int) -> str:
    if days < 0:
        return EXPIRED
    if days <= critical_days:
        return CRITICAL
    if days <= warn_days:
        return WARNING
    return OK


def check_remote(host: str, port: int, timeout: float, warn_days: int, critical_days: int,
                 now: Optional[datetime]) -> Result:
    label = "%s:%d" % (host, port)
    try:
        certificate = parse_der(fetch_der(host, port, timeout))
    except (OSError, ssl.SSLError, ValueError) as error:
        return Result(label, None, UNREACHABLE, None, str(error))
    remaining = days_left(certificate.not_after, now)
    return Result(label, certificate, classify(remaining, warn_days, critical_days), remaining)


def check_file(path: str, warn_days: int, critical_days: int, now: Optional[datetime]) -> Result:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            certificate = parse_pem(handle.read())
    except (OSError, ValueError) as error:
        return Result(path, None, UNREACHABLE, None, str(error))
    remaining = days_left(certificate.not_after, now)
    return Result(path, certificate, classify(remaining, warn_days, critical_days), remaining)


def exit_code(results: List[Result]) -> int:
    worst = 0
    for result in results:
        worst = max(worst, SEVERITY.get(result.status, 0))
    return worst


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------


def render_text(results: List[Result], warn_days: int, critical_days: int) -> str:
    lines = ["=" * 78, " Certificate expiry check", "=" * 78]
    lines.append(" Time    : %s" % datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
    lines.append(" Thresholds: warning at %d days, critical at %d days" % (warn_days, critical_days))
    lines.append("")
    lines.append("   %-30s %-24s %-12s %7s  %s" % ("TARGET", "COMMON NAME", "EXPIRES", "DAYS", "STATUS"))
    for result in results:
        if result.certificate is None:
            lines.append("   %-30s %-24s %-12s %7s  %s" % (result.label[:30], "-", "-", "-", result.status))
            lines.append("      %s" % result.note)
            continue
        lines.append(
            "   %-30s %-24s %-12s %7.1f  %s"
            % (
                result.label[:30],
                (result.certificate.subject_cn or "-")[:24],
                result.certificate.not_after.strftime("%Y-%m-%d"),
                result.days_left if result.days_left is not None else 0.0,
                result.status,
            )
        )
    counts = {}
    for result in results:
        counts[result.status] = counts.get(result.status, 0) + 1
    summary = ", ".join("%d %s" % (count, status) for status, count in sorted(counts.items()))
    lines.append("")
    lines.append(" Result: %d target(s) - %s; exit code %d" % (len(results), summary, exit_code(results)))
    return "\n".join(lines)


def render_html(results: List[Result], warn_days: int, critical_days: int) -> str:
    def esc(value: object) -> str:
        return html_mod.escape(str(value))

    css = {OK: "ok", WARNING: "warn", CRITICAL: "crit", EXPIRED: "crit", UNREACHABLE: "unknown"}
    rows = []
    for result in results:
        certificate = result.certificate
        rows.append(
            "<tr><td>%s</td><td>%s</td><td>%s</td><td class='num'>%s</td><td class='%s'>%s</td></tr>"
            % (
                esc(result.label),
                esc(certificate.subject_cn if certificate else "-"),
                esc(certificate.not_after.strftime("%Y-%m-%d") if certificate else "-"),
                esc("%.1f" % result.days_left if result.days_left is not None else "-"),
                css.get(result.status, "unknown"),
                esc(result.status),
            )
        )
    return """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>Certificate expiry check</title>
<style>
 body {{ font-family: -apple-system, "Segoe UI", Roboto, Arial, sans-serif; margin: 0; padding: 32px; background: #f6f7f9; color: #1d232b; }}
 h1 {{ font-size: 22px; margin: 0 0 4px; }}
 .meta {{ color: #5b6773; font-size: 13px; margin-bottom: 24px; }}
 table {{ border-collapse: collapse; width: 100%; background: #fff; border: 1px solid #e2e6ea; }}
 th, td {{ padding: 8px 12px; text-align: left; font-size: 13px; border-bottom: 1px solid #eef1f4; }}
 th {{ background: #f0f3f6; font-size: 12px; text-transform: uppercase; color: #5b6773; }}
 td.num {{ text-align: right; font-variant-numeric: tabular-nums; }}
 td.ok {{ color: #1c7c3c; }} td.warn {{ color: #a86400; font-weight: 600; }}
 td.crit {{ color: #b3261e; font-weight: 700; }} td.unknown {{ color: #5b6773; }}
</style></head><body>
<h1>Certificate expiry check</h1>
<div class="meta">{time} &middot; warning at {warn} days, critical at {critical} days &middot; {count} target(s)</div>
<table><thead><tr><th>Target</th><th>Common name</th><th>Expires</th><th>Days left</th><th>Status</th></tr></thead>
<tbody>{rows}</tbody></table>
</body></html>
""".format(
        time=esc(datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")),
        warn=warn_days,
        critical=critical_days,
        count=len(results),
        rows="".join(rows),
    )


def build_json(results: List[Result]) -> dict:
    return {
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "exit_code": exit_code(results),
        "results": [
            {
                "target": result.label,
                "status": result.status,
                "days_left": round(result.days_left, 2) if result.days_left is not None else None,
                "subject_cn": result.certificate.subject_cn if result.certificate else None,
                "issuer_cn": result.certificate.issuer_cn if result.certificate else None,
                "not_before": result.certificate.not_before.isoformat() if result.certificate else None,
                "not_after": result.certificate.not_after.isoformat() if result.certificate else None,
                "note": result.note,
            }
            for result in results
        ],
    }


# --------------------------------------------------------------------------
# Self test
# --------------------------------------------------------------------------

# Two self-signed certificates generated for the test only: one valid for years, one
# about to expire. They contain no private keys and are not used by anything.
SELFTEST_PEM_LONG = """-----BEGIN CERTIFICATE-----
MIIDPzCCAiegAwIBAgIUV1MMI6RkUjJFohtUcw7Ym5IL6hcwDQYJKoZIhvcNAQEL
BQAwLzEbMBkGA1UEAwwScG9ydGFsLmV4YW1wbGUuY29tMRAwDgYDVQQKDAdFeGFt
cGxlMB4XDTI2MTIyODA3MjEwMFoXDTI3MDcxNjA3MjEwMFowLzEbMBkGA1UEAwwS
cG9ydGFsLmV4YW1wbGUuY29tMRAwDgYDVQQKDAdFeGFtcGxlMIIBIjANBgkqhkiG
9w0BAQEFAAOCAQ8AMIIBCgKCAQEAuQam72Npk6MyHt0eWtZd1pZOTQLmYA3t6xaF
kxlC7lwUl51thaQR0X/w4q5+3VEMTlMjGu4qm91fSvO2M7Jzm/NfuYQViFVaEOCl
8iWrx9FObHoj7whD1oqVqwWqRfKP/TBhHXXMp9h91tcfxBfKJXEZnSgJ2CbCjCYn
eJfyYBAV26qiGycEj01olmMEhWX2QDn0Zl/BZCz5v3yI+Zmg4ZZo3kdzePtMooVH
F9MkEdIzkRLL7r+g7VgnJYQTMAatvBOd9Mlezbv8mTzT27Y7B3t3RfHKPtZbDJ8G
0/gZxUf3TtaF+jk+DU0F5/PaKWLmiNG3aLSd5hNsSjxlA4TsWwIDAQABo1MwUTAd
BgNVHQ4EFgQUi1wt4NSAKIe9/oIxT4w2s0z7u+8wHwYDVR0jBBgwFoAUi1wt4NSA
KIe9/oIxT4w2s0z7u+8wDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOC
AQEAR3xF3Fd+GLEES1IIoL76r/xUYE7P9vRaGYNa2YkShhfLlHDFMSFiTb487atk
WsRppaQyvE0IeS9vLKHncSCuYqXdwLHL3ffbYM66x2iF1YR7lklzbBXsYqKuOuvq
8UnKb8Q+cWHoHQqNdtZvbEtcHjMaaQZIXvo7EtupkFHBacEiEyMxicPF3uz137TM
Vv9Ksekaw2jeMKE/vvJhUzXv2IfS6UJcWPtasTuVlmvbrJs8pMY4nORqpglGAQo8
xPQwWk/vFhAACv/IrGwcmW4zLLkcAbU4SWV8TyMlrQVe5emuP9GckkpI1s8yPZEL
7wDL+AP2UX2KAOxCzei+QAIMLQ==
-----END CERTIFICATE-----"""

SELFTEST_PEM_SHORT = """-----BEGIN CERTIFICATE-----
MIIDOTCCAiGgAwIBAgIUNVyjZX/D0EVHvNtZP8a0rMa81ZIwDQYJKoZIhvcNAQEL
BQAwLDEYMBYGA1UEAwwPdnBuLmV4YW1wbGUuY29tMRAwDgYDVQQKDAdFeGFtcGxl
MB4XDTI2MTIyODA3MjEwMFoXDTI2MTIzMTA3MjEwMFowLDEYMBYGA1UEAwwPdnBu
LmV4YW1wbGUuY29tMRAwDgYDVQQKDAdFeGFtcGxlMIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEA2VmH1rorYnotxQFqz6cH9WfhnJWGvdfJ7rVnFo+bbON+
dMDqvzBcbYL+TrD4+qffpJ6wpQlYgndUyMINzBZVaba80w4L0RNSjuJHkoIBHXWE
29NCr5Capzo2t70XdziXktgRatLxLxbx4BvMGLz0AIonV+FCzZvFhyQ0E8YjB2hX
SUZO0ENVNUN7rxe6SvlugC8qM1q2i6MOAKSdYMAxIlUQXxlwIHiS0m8HTiKHE9BG
p0K8V7PW/USiw7M++YebG8RoE3Zo6ke+iFuehhXN251HjC16RIYAq01S/xdkYvYE
RUZ69cK82KseeCejXZ3h37WkCFR9/J0tE/qv7nY2EwIDAQABo1MwUTAdBgNVHQ4E
FgQUbABQV0vYgHsnDCBhJhchmF+Ow1YwHwYDVR0jBBgwFoAUbABQV0vYgHsnDCBh
JhchmF+Ow1YwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAiucC
ucb87M5JnnRmftl5sPh8V8qiB6lrMSpKEnfUUHe5HBJ9yuhAC6tK4HfWQnHr0FxH
95iZR5X1Isn4vjthiYWEEFUyMCO1sXdlIn3RGrwCUCKZNZMg9xMnby5uGzov3xQk
sdsYOtVwESX7o4+3lkaFV6u2fbEn3zJU9RiUIWGhZc+Yy1NSxZN7YK4wcKI5dSFY
4VAMEfK/Y41frOVhw7Pxo2CC77KFc7umKWS9PB7fRRL9mM18o/VmVJaARQNml7tf
qADkYfPjWKEXOLUMVnCkTlkMN4NwvAfpaFsqJiTLw+1JL5LpTLwdp8YULUJkCA4J
dXNg22D+jpg9Bxbbug==
-----END CERTIFICATE-----"""



def run_selftest() -> int:
    checks = 0
    failures = 0

    def check(name: str, condition: bool) -> None:
        nonlocal checks, failures
        checks += 1
        if condition:
            print("PASS  %s" % name)
        else:
            failures += 1
            print("FAIL  %s" % name)

    check("classify: expired", classify(-0.5, 30, 7) == EXPIRED)
    check("classify: last day is critical", classify(0.4, 30, 7) == CRITICAL)
    check("classify: inside critical window", classify(6.9, 30, 7) == CRITICAL)
    check("classify: inside warning window", classify(8.0, 30, 7) == WARNING)
    check("classify: comfortable", classify(120.0, 30, 7) == OK)

    now = datetime(2026, 12, 28, 12, 0, tzinfo=timezone.utc)
    check(
        "days_left arithmetic",
        abs(days_left(datetime(2027, 1, 4, 12, 0, tzinfo=timezone.utc), now) - 7.0) < 0.001,
    )
    check(
        "days_left handles naive dates",
        abs(days_left(datetime(2027, 1, 4, 12, 0), now) - 7.0) < 0.001,
    )

    # Two real certificates, generated for this test and embedded so the checks run offline.
    import tempfile
    import os

    long_cert = parse_pem(SELFTEST_PEM_LONG)
    check("long certificate parses", long_cert.subject_cn == "portal.example.com")
    check("issuer read", long_cert.issuer_cn == "portal.example.com")
    check("validity is ordered", long_cert.not_before < long_cert.not_after)
    check("expiry year read", long_cert.not_after.year >= 2027)

    short_cert = parse_pem(SELFTEST_PEM_SHORT)
    check("short certificate parses", short_cert.subject_cn == "vpn.example.com")
    check(
        "short certificate expires before the long one",
        short_cert.not_after < long_cert.not_after,
    )
    check(
        "days_left on the short certificate is small",
        days_left(short_cert.not_after, short_cert.not_before) < 10,
    )
    check(
        "status of a three day certificate is critical",
        classify(days_left(short_cert.not_after, short_cert.not_before), 30, 7) == CRITICAL,
    )
    check(
        "status of the long certificate is ok",
        classify(days_left(long_cert.not_after, long_cert.not_before), 30, 7) == OK,
    )

    path = os.path.join(tempfile.gettempdir(), "selftest-cert.pem")
    try:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(SELFTEST_PEM_LONG)
        result = check_file(path, 30, 7, now)
        check("file check returns a result", result.label.endswith("selftest-cert.pem"))
        check("file check reads the common name", result.certificate.subject_cn == "portal.example.com")
    finally:
        try:
            os.remove(path)
        except OSError:
            pass

    bad = os.path.join(tempfile.gettempdir(), "selftest-bad.pem")
    try:
        with open(bad, "w", encoding="utf-8") as handle:
            handle.write("not a certificate")
        missing = check_file(bad, 30, 7, now)
        check("garbage file is reported, not crashed", missing.status == UNREACHABLE)
        check("unreachable is not silent", exit_code([missing]) == 2)
    finally:
        try:
            os.remove(bad)
        except OSError:
            pass

    results = [
        Result("ok.example:443", Certificate("ok.example", "CA", now, now.replace(year=2027)), OK, 200.0),
        Result("soon.example:443", Certificate("soon.example", "CA", now, now), WARNING, 20.0),
    ]
    check("exit code takes the worst result", exit_code(results) == 2)
    text = render_text(results, 30, 7)
    check("text report renders", "Certificate expiry check" in text and "soon.example" in text)
    payload = build_json(results)
    check("json payload", payload["exit_code"] == 2 and len(payload["results"]) == 2)
    markup = render_html(results, 30, 7)
    check("html report renders", markup.startswith("<!DOCTYPE html>"))

    print("")
    print("%d checks, %d failure(s)" % (checks, failures))
    return 1 if failures else 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------


def read_targets(path: str) -> List[str]:
    targets = []
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            text = line.split("#", 1)[0].strip()
            if text:
                targets.append(text)
    return targets


def split_target(text: str) -> Tuple[str, int]:
    value = text.strip()
    if value.startswith("https://"):
        value = value[len("https://"):]
    value = value.rstrip("/")
    if ":" in value:
        host, _, port_text = value.rpartition(":")
        if port_text.isdigit():
            return host, int(port_text)
    return value, 443


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check TLS certificate expiry for hosts and certificate files.",
        epilog="Exit codes: 0 all fine, 2 warning (expiring soon or unreachable), 3 expired or critical.",
    )
    parser.add_argument("--target", action="append", default=[], metavar="HOST[:PORT]",
                        help="host to check (repeatable); default port 443")
    parser.add_argument("--targets", metavar="FILE", help="file with one host[:port] per line")
    parser.add_argument("--cert", action="append", default=[], metavar="FILE",
                        help="certificate file in PEM form (repeatable)")
    parser.add_argument("--warn-days", type=int, default=30, help="warning threshold in days (default 30)")
    parser.add_argument("--critical-days", type=int, default=7, help="critical threshold in days (default 7)")
    parser.add_argument("--timeout", type=float, default=5.0, help="connection timeout in seconds (default 5)")
    parser.add_argument("--json", metavar="FILE", help="write a machine readable report")
    parser.add_argument("--html", metavar="FILE", help="write a standalone HTML report")
    parser.add_argument("--now", metavar="ISO", help="evaluate against this time instead of now")
    parser.add_argument("--selftest", action="store_true", help="run the built-in checks and exit")
    args = parser.parse_args(argv)

    if args.selftest:
        return run_selftest()

    now = None
    if args.now:
        try:
            now = datetime.fromisoformat(args.now.replace("Z", "+00:00"))
            if now.tzinfo is None:
                now = now.replace(tzinfo=timezone.utc)
        except ValueError:
            parser.error("could not parse --now")

    targets = list(args.target)
    if args.targets:
        targets.extend(read_targets(args.targets))
    if not targets and not args.cert:
        parser.error("give at least one --target, --targets or --cert (or use --selftest)")

    results: List[Result] = []
    for target in targets:
        host, port = split_target(target)
        results.append(check_remote(host, port, args.timeout, args.warn_days, args.critical_days, now))
    for path in args.cert:
        results.append(check_file(path, args.warn_days, args.critical_days, now))

    print(render_text(results, args.warn_days, args.critical_days))

    if args.json:
        with open(args.json, "w", encoding="utf-8") as handle:
            json.dump(build_json(results), handle, indent=2)
            handle.write("\n")
        print("Wrote JSON report to %s" % args.json)
    if args.html:
        with open(args.html, "w", encoding="utf-8") as handle:
            handle.write(render_html(results, args.warn_days, args.critical_days))
        print("Wrote HTML report to %s" % args.html)

    return exit_code(results)


if __name__ == "__main__":
    sys.exit(main())
