"""Daily expiry check, run by GitHub Actions once a day (.github/workflows/expiry.yml).

Two kinds of dates are watched:

* the registration of every product domain in ``checks.json`` → ``domains``, read from public RDAP: the registry's
  RDAP address comes from the IANA bootstrap file, with ``rdap.org`` (which redirects to the registry) as a fallback;
* the TLS certificate of every name the uptime checks use (the hosts of ``checks.json`` → ``checks`` and the licence
  names of ``failover.LICENCE_HOSTS``), read from a normal verified TLS handshake.

A date ≤ ``WARN_DAYS`` days away, a certificate that fails verification and a lookup that fails twice in a row all
open one issue labelled ``expiry:<domain|cert>:<name>`` and send one Telegram message. While the issue is open the
message is repeated at most once per UTC day (the day of the last message is kept in the issue body), and at once when
the state changes (for example from «не удалось проверить» to a real date). When the date is fine again the issue is
closed and a «в порядке» message goes out.

Environment: GITHUB_TOKEN and GITHUB_REPOSITORY (given by Actions); TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID
(repository secrets, optional). ``python3 expiry.py --dry-run`` only prints the dates (no GitHub, no Telegram).
"""
from __future__ import annotations

import json
import math
import os
import re
import socket
import ssl
import sys
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import check
import failover

WARN_DAYS = 30
URGENT_DAYS = 7
BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
FALLBACK_RDAP = "https://rdap.org/domain/"
TIMEOUT_SECONDS = 20
MAX_RDAP_BYTES = 1024 * 1024
STATE_RE = re.compile(r"<!-- expiry-state: (ok|warn|urgent|bad|unknown) (\d{4}-\d{2}-\d{2}) -->")
DATE_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|z|[+-]\d{2}:?\d{2})?$")


# ---- dates -----------------------------------------------------------------------------------------------------------

def parse_rdap_date(value: str) -> datetime:
    """An RDAP ``eventDate`` (RFC 3339) as an aware UTC datetime.

    Registries differ in the fraction (``.4Z``, ``.681Z``, none) and the zone (``Z``, ``+00:00``, ``+0000``); a date
    without a zone is read as UTC. Raises ValueError on anything else.
    """
    match = DATE_RE.match(value.strip())
    if not match:
        raise ValueError(f"not an RFC 3339 date: {value[:40]!r}")
    year, month, day, hour, minute, second, fraction, zone = match.groups()
    micro = int((fraction or "0")[:6].ljust(6, "0"))
    zone_info = timezone.utc
    if zone and zone not in ("Z", "z"):
        digits = zone[1:].replace(":", "")
        offset = timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
        zone_info = timezone(offset if zone[0] == "+" else -offset)
    return datetime(int(year), int(month), int(day), int(hour), int(minute), int(second), micro,
                    tzinfo=zone_info).astimezone(timezone.utc)


def rdap_expiration(document: dict) -> datetime | None:
    """The ``expiration`` event of an RDAP domain answer, or None when the registry does not publish one."""
    for event in document.get("events") or []:
        if isinstance(event, dict) and str(event.get("eventAction", "")).lower() == "expiration":
            return parse_rdap_date(str(event.get("eventDate", "")))
    return None


def days_left(expires: datetime, now: datetime) -> int:
    """Whole days until ``expires`` (rounded down; negative once it has passed)."""
    return math.floor((expires - now).total_seconds() / 86400)


# ---- lookups ---------------------------------------------------------------------------------------------------------

def rdap_base(domain: str, bootstrap: dict) -> str | None:
    """The registry RDAP base URL for ``domain`` from the IANA bootstrap file (longest matching suffix)."""
    labels = domain.lower().rstrip(".").split(".")
    best: tuple[int, str] | None = None
    for service in bootstrap.get("services") or []:
        if not (isinstance(service, list) and len(service) >= 2 and service[1]):
            continue
        for suffix in service[0]:
            suffix_labels = str(suffix).lower().split(".")
            if labels[-len(suffix_labels):] == suffix_labels and (best is None or len(suffix_labels) > best[0]):
                https = [url for url in service[1] if str(url).startswith("https://")]
                if https:
                    best = (len(suffix_labels), https[0])
    return best[1] if best else None


def get_json(url: str) -> dict:
    request = urllib.request.Request(url, headers={"User-Agent": check.USER_AGENT,
                                                   "Accept": "application/rdap+json, application/json"})
    with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:   # follows registry redirects
        data = json.loads(response.read(MAX_RDAP_BYTES))
    if not isinstance(data, dict):
        raise ValueError("RDAP answer is not an object")
    return data


def domain_expiry(domain: str, bootstrap: dict | None) -> datetime:
    """Registration expiry of ``domain``. Raises with a short reason when no source gives a date."""
    urls = []
    base = rdap_base(domain, bootstrap) if bootstrap else None
    if base:
        urls.append(base.rstrip("/") + "/domain/" + urllib.parse.quote(domain))
    urls.append(FALLBACK_RDAP + urllib.parse.quote(domain))
    reasons = []
    for url in urls:
        try:
            expires = rdap_expiration(get_json(url))
        except Exception as error:  # noqa: BLE001 — HTTP error, timeout, bad JSON or date: try the next source
            reasons.append(f"{urllib.parse.urlsplit(url).netloc}: {type(error).__name__}: {str(error)[:100]}")
            continue
        if expires is not None:
            return expires
        reasons.append(f"{urllib.parse.urlsplit(url).netloc}: no expiration event")
    raise LookupError("; ".join(reasons))


class CertificateRejected(Exception):
    """The certificate itself is wrong (expired, wrong name, unknown issuer): a real problem, not a lookup failure."""


def certificate_expiry(host: str, port: int = 443) -> datetime:
    """``notAfter`` of the certificate ``host`` presents, after the same verification a browser does."""
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=TIMEOUT_SECONDS) as raw:
            with context.wrap_socket(raw, server_hostname=host) as tls:
                certificate = tls.getpeercert()
    except ssl.SSLCertVerificationError as error:
        raise CertificateRejected(error.verify_message or str(error)[:120]) from error
    return datetime.fromtimestamp(ssl.cert_time_to_seconds(certificate["notAfter"]), timezone.utc)


def with_retry(lookup, *args):
    """``lookup(*args)``, tried twice 20 seconds apart; a rejected certificate is final at once."""
    for attempt in range(check.ATTEMPTS):
        try:
            return lookup(*args)
        except CertificateRejected:
            raise
        except Exception:  # noqa: BLE001
            if attempt + 1 >= check.ATTEMPTS:
                raise
            time.sleep(check.RETRY_SECONDS)
    raise AssertionError("unreachable")


# ---- what to say -----------------------------------------------------------------------------------------------------

def tls_hosts(checks: list) -> list[str]:
    """Every name the uptime checks reach, plus the licence names the failover manages."""
    hosts = {urllib.parse.urlsplit(str(item.get("url", ""))).hostname for item in checks if isinstance(item, dict)}
    hosts.update(failover.LICENCE_HOSTS)
    return sorted(host for host in hosts if host)


def assess(kind: str, name: str, now: datetime, expires: datetime | None = None, error: Exception | None = None
           ) -> dict:
    """{"state": ok|warn|urgent|bad|unknown, "title": ..., "text": ...} for one domain or certificate."""
    what = "Домен" if kind == "domain" else "Сертификат"
    of_what = "домена" if kind == "domain" else "сертификата"
    if isinstance(error, CertificateRejected):
        return {"state": "bad", "title": f"{what} {name} не проходит проверку",
                "text": f"{what} {name} не проходит проверку TLS: {error}"}
    if error is not None or expires is None:
        reason = f"{type(error).__name__}: {str(error)[:300]}" if error is not None else "нет даты"
        return {"state": "unknown", "title": f"Не удалось проверить срок {of_what} {name}",
                "text": f"Не удалось проверить срок {of_what} {name}: {reason}"}
    days = days_left(expires, now)
    date = expires.strftime("%Y-%m-%d")
    if days < 0:
        return {"state": "bad", "title": f"{what} {name} истёк",
                "text": f"{what} {name} истёк {date} ({-days} дн. назад)"}
    if days <= WARN_DAYS:
        state = "urgent" if days <= URGENT_DAYS else "warn"
        return {"state": state, "title": f"{what} {name}: осталось {days} дн.",
                "text": f"{what} {name} действует до {date}, осталось {days} дн."}
    return {"state": "ok", "title": f"{what} {name} в порядке", "text": f"{what} {name}: до {date}, {days} дн."}


def decide(previous: tuple[str, str] | None, issue_open: bool, state: str, today: str) -> str | None:
    """What to do for one name: "open", "update", "remind", "close" or None (nothing).

    ``previous`` is (state, UTC day of the last message) from the open issue's body; ``today`` is YYYY-MM-DD (UTC).
    """
    if state == "ok":
        return "close" if issue_open else None
    if not issue_open:
        return "open"
    if previous is None or previous[0] != state:
        return "update"
    return "remind" if previous[1] != today else None


def read_state(body: str | None) -> tuple[str, str] | None:
    match = STATE_RE.search(body or "")
    return (match.group(1), match.group(2)) if match else None


def issue_body(result: dict, kind: str, today: str) -> str:
    hint = ("Продлите домен или проверьте автопродление у регистратора." if kind == "domain"
            else "Проверьте выпуск и продление сертификата для этого имени.")
    return (f"{result['text']}.\n\n{hint} Issue закроется сам, когда срок снова будет больше {WARN_DAYS} дн.\n\n"
            f"<!-- expiry-state: {result['state']} {today} -->")


ICONS = {"warn": "🟠", "urgent": "🔴", "bad": "🔴", "unknown": "⚪"}


# ---- run -------------------------------------------------------------------------------------------------------------

def collect(config: dict, now: datetime) -> list[tuple[str, str, dict]]:
    """[(kind, name, assessment)] for every domain and certificate."""
    results = []
    try:
        bootstrap = get_json(BOOTSTRAP_URL)
    except Exception as error:  # noqa: BLE001 — rdap.org is the fallback
        print(f"IANA bootstrap unavailable ({type(error).__name__}), using {FALLBACK_RDAP} only", file=sys.stderr)
        bootstrap = None
    for domain in config.get("domains", []):
        try:
            results.append(("domain", domain, assess("domain", domain, now, expires=with_retry(
                domain_expiry, domain, bootstrap))))
        except Exception as error:  # noqa: BLE001
            results.append(("domain", domain, assess("domain", domain, now, error=error)))
    for host in tls_hosts(config["checks"]):
        try:
            results.append(("cert", host, assess("cert", host, now, expires=with_retry(certificate_expiry, host))))
        except Exception as error:  # noqa: BLE001
            results.append(("cert", host, assess("cert", host, now, error=error)))
    return results


def open_expiry_issues(repo: str) -> dict:
    open_issues = check.github("GET", f"/repos/{repo}/issues?state=open&per_page=100") or []
    return {label["name"]: issue for issue in open_issues for label in issue.get("labels", [])
            if label["name"].startswith("expiry:")}


def report(repo: str, results: list, now: datetime) -> int:
    """Open, remind, update or close the issue of every name; the number of names GitHub refused."""
    today = now.strftime("%Y-%m-%d")
    by_label = open_expiry_issues(repo)
    failed = 0
    for kind, name, result in results:
        label = f"expiry:{kind}:{name}"
        issue = by_label.get(label)
        action = decide(read_state(issue and issue.get("body")), issue is not None, result["state"], today)
        if action is None:
            continue
        print(f"{label}: {action}")
        try:
            notify(repo, kind, label, issue, action, result, today)
        except Exception as error:  # noqa: BLE001 — one refused call must not hide the other names
            failed += 1
            print(f"{label}: GitHub {type(error).__name__}: {str(error)[:200]}", file=sys.stderr)
    return failed


def notify(repo: str, kind: str, label: str, issue: dict | None, action: str, result: dict, today: str) -> None:
    if action == "open":
        check.github("POST", f"/repos/{repo}/issues", {"title": result["title"],
                                                     "body": issue_body(result, kind, today),
                                                     "labels": ["expiry", label]})
    elif action in ("update", "remind"):
        check.github("PATCH", f"/repos/{repo}/issues/{issue['number']}",
                     {"title": result["title"], "body": issue_body(result, kind, today)})
        check.github("POST", f"/repos/{repo}/issues/{issue['number']}/comments",
                     {"body": f"{today}: {result['text']}."})
    elif action == "close":
        check.github("POST", f"/repos/{repo}/issues/{issue['number']}/comments",
                     {"body": f"{today}: {result['text']}. Закрыто."})
        check.github("PATCH", f"/repos/{repo}/issues/{issue['number']}", {"state": "closed"})
        check.telegram(f"🟢 {result['text']}")
        return
    check.telegram(f"{ICONS[result['state']]} {result['text']}")

def main() -> int:
    config = json.loads(Path(__file__).with_name("checks.json").read_text(encoding="utf-8"))
    config["checks"] = check.load_checks(strict=False)
    now = datetime.now(timezone.utc)
    results = collect(config, now)
    for kind, name, result in results:
        print(f"{result['state'].upper():8} {kind:6} {name}: {result['text']}")
    if "--dry-run" in sys.argv[1:]:
        return 0
    return 1 if report(os.environ["GITHUB_REPOSITORY"], results, now) else 0


if __name__ == "__main__":
    sys.exit(main())
