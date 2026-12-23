"""Socium uptime check, run by GitHub Actions every 5 minutes (.github/workflows/monitor.yml).

Every check in checks.json is tried twice, 20 seconds apart, so one dropped packet is not an incident. A check that
fails both times opens one issue labelled ``down:<id>`` and sends one Telegram message; when it passes again the
issue is closed with the downtime and a «recovered» message goes out. Open issues are the state, so nothing is kept
between runs and a run never repeats an alert.

A check passes when the status is ``expect_status`` and, if the check names them, the answer carries its own
content: every string of ``expect_text`` in the body, every key/value of ``expect_json`` in a JSON object body, or
(with ``"follow_redirects": false``) the ``Location`` of ``expect_location``. A parking page or a default web server
page answers 200 as well, so a 200 alone is not proof that the right service is up.

Environment: GITHUB_TOKEN and GITHUB_REPOSITORY (given by Actions); TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID
(repository secrets, optional: without them only issues are used).

``python3 check.py --dry-run`` runs every check once and only prints the results (no GitHub, no Telegram).
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

import failover

ATTEMPTS = 2
RETRY_SECONDS = 20
TIMEOUT_SECONDS = 15
USER_AGENT = "socium-status-monitor/1"
API = "https://api.github.com"
MAX_BODY_BYTES = 2 * 1024 * 1024   # the largest checked page is far below this
REQUIRED_KEYS = {"id": str, "name": str, "url": str, "expect_status": int, "critical": bool}
OPTIONAL_KEYS = {"expect_text": list, "expect_json": dict, "expect_location": str, "follow_redirects": bool}


class _KeepRedirect(urllib.request.HTTPRedirectHandler):
    """Hand a 3xx back as an HTTPError, so a redirect check sees the status and the Location itself."""

    def redirect_request(self, *args, **kwargs):
        return None


def fetch(url: str, follow_redirects: bool = True) -> tuple[int, str, bytes]:
    """One HTTP GET: (status, Location header, body). Raises on DNS, TLS, timeout or a refused connection."""
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    opener = urllib.request.build_opener() if follow_redirects else urllib.request.build_opener(_KeepRedirect)
    try:
        with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            return response.status, response.headers.get("Location", ""), response.read(MAX_BODY_BYTES)
    except urllib.error.HTTPError as error:
        # A refusal has a body too: «sign in first» (401) of our API is an answer, the same number of a stranger is not.
        with error:
            location = error.headers.get("Location", "") if error.headers else ""
            try:
                body = error.read(MAX_BODY_BYTES)
            except Exception:  # noqa: BLE001 — the status is known, a body that stopped half-way changes nothing
                body = b""
        return error.code, location, body


def judge(check: dict, status: int, location: str, body: bytes) -> str | None:
    """None when the answer is the one the check expects, otherwise a short description of what is wrong."""
    if status != check.get("expect_status", 200):
        return f"HTTP {status}"
    expected_location = check.get("expect_location")
    if expected_location is not None and location != expected_location:
        return f"HTTP {status}, redirect to {location[:120] or 'nowhere'}"
    text = body.decode("utf-8", errors="replace")
    for marker in check.get("expect_text", []):
        if marker not in text:
            return f"HTTP {status}, page marker missing: {marker}"
    expected_json = check.get("expect_json")
    if expected_json:
        try:
            data = json.loads(text)
        except ValueError:
            return f"HTTP {status}, answer is not JSON"
        if not isinstance(data, dict):
            return f"HTTP {status}, JSON answer is not an object"
        for key, value in expected_json.items():
            if data.get(key) != value:
                return f"HTTP {status}, JSON {key}={str(data.get(key))[:60]!r}"
    return None


def probe(check: dict) -> tuple[bool, str]:
    """One check: (ok, short reason)."""
    started = time.monotonic()
    try:
        status, location, body = fetch(check["url"], check.get("follow_redirects", True))
    except Exception as error:  # noqa: BLE001 — DNS, TLS, timeout, refused: all mean «down»
        return False, f"{type(error).__name__}: {str(error)[:160]}"
    elapsed = int((time.monotonic() - started) * 1000)
    try:
        problem = judge(check, status, location, body)
    except Exception as error:  # noqa: BLE001 — a malformed entry in checks.json must not end the round
        problem = f"checks.json entry malformed ({type(error).__name__})"
    if problem:
        return False, f"{problem} ({elapsed} ms)"
    return True, f"HTTP {status} ({elapsed} ms)"


def load_checks(path: Path | None = None, strict: bool = True) -> list[dict]:
    """checks.json, validated, so a typo in a key fails the test workflow instead of silently weakening a check.

    The monitor itself loads with ``strict=False``: a mistake is printed and the watch goes on, because a monitor
    that stops on a typo watches nothing.
    """
    path = path or Path(__file__).with_name("checks.json")
    checks = json.loads(path.read_text(encoding="utf-8"))["checks"]
    try:
        validate(checks)
    except ValueError as error:
        if strict:
            raise
        print(f"{error} (the watch goes on; fix checks.json)", file=sys.stderr)
    return checks


def validate(checks: list) -> None:
    seen: set = set()
    for check in checks:
        if not isinstance(check, dict):
            raise ValueError("checks.json: every check must be an object")
        for key, kind in REQUIRED_KEYS.items():
            if type(check.get(key)) is not kind:
                raise ValueError(f"checks.json: {check.get('id', '?')}: {key} must be {kind.__name__}")
        for key, value in check.items():
            if key not in REQUIRED_KEYS and type(value) is not OPTIONAL_KEYS.get(key):
                raise ValueError(f"checks.json: {check['id']}: unknown or malformed key {key}")
        if not check["url"].startswith("https://"):
            raise ValueError(f"checks.json: {check['id']}: url must be https")
        if not all(isinstance(marker, str) and marker for marker in check.get("expect_text", [])):
            raise ValueError(f"checks.json: {check['id']}: expect_text must hold non-empty strings")
        if "expect_location" in check and check.get("follow_redirects", True):
            raise ValueError(f"checks.json: {check['id']}: expect_location needs \"follow_redirects\": false")
        if check["id"] in seen:
            raise ValueError(f"checks.json: duplicate id {check['id']}")
        seen.add(check["id"])


def check_with_retry(check: dict) -> tuple[bool, str]:
    reason = ""
    for attempt in range(ATTEMPTS):
        ok, reason = probe(check)
        if ok:
            return True, reason
        if attempt + 1 < ATTEMPTS:
            time.sleep(RETRY_SECONDS)
    return False, reason


def github(method: str, path: str, body: dict | None = None):
    request = urllib.request.Request(
        f"{API}{path}", method=method, data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}", "Accept": "application/vnd.github+json",
                 "User-Agent": USER_AGENT, "X-GitHub-Api-Version": "2022-11-28"})
    with urllib.request.urlopen(request, timeout=30) as response:
        raw = response.read()
    return json.loads(raw) if raw else None


def telegram(text: str) -> None:
    token, chat = os.environ.get("TELEGRAM_BOT_TOKEN"), os.environ.get("TELEGRAM_CHAT_ID")
    if not token or not chat:
        print(f"NOT TOLD, Telegram is not set up: {text}", file=sys.stderr)
        return
    data = urllib.parse.urlencode({"chat_id": chat, "text": text, "disable_web_page_preview": "true"}).encode()
    try:
        urllib.request.urlopen(urllib.request.Request(
            f"https://api.telegram.org/bot{token}/sendMessage", data=data), timeout=20).read()
    except Exception as error:  # noqa: BLE001 — the issue is still there; never fail the run on Telegram
        print(f"telegram failed: {type(error).__name__}", file=sys.stderr)


def telegram_problem() -> str | None:
    """None when a message would reach the chat, otherwise why not. Nothing is sent: the bot is asked for the chat.

    The two secrets were never set, every message was dropped without a word, and the outages of 9 and 21 December 2026
    were seen by nobody (audit 2026-12-21, В2).
    """
    missing = [name for name in ("TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID") if not os.environ.get(name)]
    if missing:
        return f"нет секрета {' и '.join(missing)}"
    query = urllib.parse.urlencode({"chat_id": os.environ["TELEGRAM_CHAT_ID"]})
    try:
        urllib.request.urlopen(f"https://api.telegram.org/bot{os.environ['TELEGRAM_BOT_TOKEN']}/getChat?{query}", timeout=20).read()
    except urllib.error.HTTPError as error:
        # The address holds the token: only the number is printed.
        return f"Telegram ответил {error.code}: неверный токен или бот не добавлен в чат"
    except Exception as error:  # noqa: BLE001 — Telegram itself is away; the watch goes on
        return f"Telegram не ответил ({type(error).__name__})"
    return None


def open_incidents(repo: str) -> dict:
    # No ?labels= filter: GitHub's label index lags a new issue by seconds, the plain list does not.
    open_issues = github("GET", f"/repos/{repo}/issues?state=open&per_page=100") or []
    return {label["name"]: issue for issue in open_issues for label in issue.get("labels", [])
            if label["name"].startswith(("down:", "failover:"))}


def main() -> int:
    """One round, or with ``--loop-minutes N`` a round every ``--interval`` seconds for N minutes.

    GitHub runs a ``*/5`` schedule rarely (once in 13 hours on 2026-11-19), so the workflow keeps one job looping
    for almost six hours and dispatches the next one itself; the schedule only restarts a broken chain. Within a
    run the open incidents are kept in memory (read once at the start), so a fresh issue is never opened twice.
    """
    args = sys.argv[1:]
    if "--telegram" in args:
        problem = telegram_problem()
        print(f"::error::Сообщения о сбоях никому не приходят: {problem}" if problem else "Telegram: чат доступен")
        return 1 if problem else 0
    checks = load_checks(strict=False)
    if "--dry-run" in args:
        failures = 0
        for check in checks:
            ok, reason = probe(check)
            failures += not ok
            print(f"{'OK  ' if ok else 'DOWN'} {check['id']}: {reason}")
        return 1 if failures else 0
    loop_minutes = int(args[args.index("--loop-minutes") + 1]) if "--loop-minutes" in args else 0
    interval = int(args[args.index("--interval") + 1]) if "--interval" in args else 300
    repo = os.environ["GITHUB_REPOSITORY"]
    by_label = open_incidents(repo)
    names = failover.records_from_env()
    dns = failover.Config(record=",".join(names))
    # Each name is resolved on its own, in the first round that reaches Cloudflare: a hiccup at the start must not
    # end the watch, and a name whose zone cannot be read must not stop the other name's failover.
    dns_configs: dict = {}
    dns_state: dict = {}
    print(f"failover: {'on for ' + ', '.join(names) if dns.enabled else 'off'}")
    deadline = time.monotonic() + loop_minutes * 60
    while True:
        started = time.monotonic()
        try:
            run_round(repo, checks, by_label)
        except Exception as error:  # noqa: BLE001 — a GitHub API hiccup must not end a six-hour watch
            print(f"round failed: {type(error).__name__}: {str(error)[:200]}", file=sys.stderr)
        if dns.enabled:
            # Every licence name moves on the same relay answer, asked once per round (owner 2026-12-04).
            relay = failover.once(lambda: failover.with_retry(failover.probe_ip, dns.primary))
            alive = failover.once(lambda: failover.with_retry(failover.probe_url, failover.ALIVE_URL))
            for name in names:
                try:
                    if name not in dns_configs:
                        dns_configs[name] = failover.for_record(name)
                    run_failover(repo, dns_configs[name], dns_state.setdefault(name, {}), by_label, relay, alive)
                except Exception as error:  # noqa: BLE001 — Cloudflare hiccup: try again next round
                    print(f"failover {name} failed: {type(error).__name__}: {str(error)[:200]}", file=sys.stderr)
        sys.stdout.flush()
        wait = interval - (time.monotonic() - started)
        if time.monotonic() + max(wait, 0) >= deadline:
            return 0
        time.sleep(max(wait, 0))


def run_round(repo: str, checks: list, by_label: dict) -> None:
    now = datetime.now(timezone.utc)
    stamp = now.strftime("%Y-%m-%d %H:%M UTC")
    failures = 0
    for check in checks:
        ok, reason = check_with_retry(check)
        label = f"down:{check['id']}"
        issue = by_label.get(label)
        print(f"{'OK  ' if ok else 'DOWN'} {check['id']}: {reason}")
        if not ok:
            failures += 1
        if not ok and issue is None:
            level = "🔴 КРИТИЧНО" if check.get("critical") else "🟠"
            by_label[label] = github("POST", f"/repos/{repo}/issues", {
                "title": f"{check['name']} не отвечает",
                "body": f"С {stamp}: `{check['url']}` — {reason}.\n\nИсследуйте по `socium-infra` "
                        "(`main-server.md`, `relay/README.md`). Issue закроется сам, когда проверка пройдёт.",
                "labels": ["incident", label]})
            telegram(f"{level} {check['name']} не отвечает\n{check['url']}\n{reason}\n{stamp}")
        elif ok and issue is not None:
            opened = datetime.fromisoformat(issue["created_at"].replace("Z", "+00:00"))
            minutes = max(1, int((now - opened).total_seconds() // 60))
            github("POST", f"/repos/{repo}/issues/{issue['number']}/comments",
                   {"body": f"Восстановилось в {stamp} ({reason}), простой около {minutes} мин."})
            github("PATCH", f"/repos/{repo}/issues/{issue['number']}", {"state": "closed"})
            by_label.pop(label, None)
            telegram(f"🟢 {check['name']} снова работает\nпростой около {minutes} мин\n{stamp}")
    print(f"{stamp}: {len(checks) - failures}/{len(checks)} checks passed")


def run_failover(repo: str, cfg: "failover.Config", state: dict, by_label: dict, relay_probe=None,
                 alive_probe=None) -> None:
    """Switch the licence record between relay and main server; one issue (label failover:<record>) while switched."""
    stamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    result = failover.step(cfg, state, relay_probe=relay_probe, alive_probe=alive_probe)
    print(f"failover {cfg.record}: {result['where']}{' (switched)' if result['changed'] else ''} — {result['reason']}")
    label, guard_label = f"failover:{cfg.record}", f"failover:guard:{cfg.record}"
    issue, guard = by_label.get(label), by_label.get(guard_label)
    if result["where"] == "guard":
        if guard is None:
            by_label[guard_label] = github("POST", f"/repos/{repo}/issues", {
                "title": f"Автопереключение {cfg.record} остановлено",
                "body": f"С {stamp}: {result['reason']}. Монитор не трогает запись, пока она не вернётся к одному "
                        "A-адресу прокладки или основного сервера без прокси Cloudflare. См. `failover.py`.",
                "labels": ["incident", guard_label]})
            telegram(f"🟠 Автопереключение {cfg.record} остановлено\n{result['reason']}\n{stamp}")
        return
    if guard is not None:
        github("PATCH", f"/repos/{repo}/issues/{guard['number']}", {"state": "closed"})
        by_label.pop(guard_label, None)
    if result["where"] == "backup" and issue is None:
        by_label[label] = github("POST", f"/repos/{repo}/issues", {
            "title": f"{cfg.record} переключён на основной сервер",
            "body": f"С {stamp}: {result['reason']}. Desktop ходит за лицензиями напрямую на основной сервер "
                    "(он сам открыл порт 443). Когда прокладка проработает "
                    f"{failover.UP_ROUNDS} проверки подряд, запись вернётся на неё и issue закроется. "
                    "Чинить прокладку: `socium-infra` → `relay/README.md`.",
            "labels": ["incident", label]})
        telegram(f"🔴 Прокладка лицензий не отвечает — {cfg.record} переключён на основной сервер\n"
                 f"{result['reason']}\n{stamp}")
    elif result["where"] == "primary" and issue is not None:
        github("POST", f"/repos/{repo}/issues/{issue['number']}/comments",
               {"body": f"В {stamp} запись вернулась на прокладку ({result['reason']})."})
        github("PATCH", f"/repos/{repo}/issues/{issue['number']}", {"state": "closed"})
        by_label.pop(label, None)
        telegram(f"🟢 {cfg.record} снова через прокладку\n{stamp}")


if __name__ == "__main__":
    sys.exit(main())
