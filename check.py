"""Socium uptime check, run by GitHub Actions every 5 minutes (.github/workflows/monitor.yml).

Every check in checks.json is tried twice, 20 seconds apart, so one dropped packet is not an incident. A check that
fails both times opens one issue labelled ``down:<id>`` and sends one Telegram message; when it passes again the
issue is closed with the downtime and a «recovered» message goes out. Open issues are the state, so nothing is kept
between runs and a run never repeats an alert.

Environment: GITHUB_TOKEN and GITHUB_REPOSITORY (given by Actions); TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID
(repository secrets, optional: without them only issues are used).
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


def probe(check: dict) -> tuple[bool, str]:
    """One HTTP GET: (ok, short reason)."""
    request = urllib.request.Request(check["url"], headers={"User-Agent": USER_AGENT})
    started = time.monotonic()
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            status = response.status
    except urllib.error.HTTPError as error:
        status = error.code
    except Exception as error:  # noqa: BLE001 — DNS, TLS, timeout, refused: all mean «down»
        return False, f"{type(error).__name__}: {str(error)[:160]}"
    elapsed = int((time.monotonic() - started) * 1000)
    if status != check.get("expect_status", 200):
        return False, f"HTTP {status} ({elapsed} ms)"
    return True, f"HTTP {status} ({elapsed} ms)"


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
        return
    data = urllib.parse.urlencode({"chat_id": chat, "text": text, "disable_web_page_preview": "true"}).encode()
    try:
        urllib.request.urlopen(urllib.request.Request(
            f"https://api.telegram.org/bot{token}/sendMessage", data=data), timeout=20).read()
    except Exception as error:  # noqa: BLE001 — the issue is still there; never fail the run on Telegram
        print(f"telegram failed: {type(error).__name__}", file=sys.stderr)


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
    loop_minutes = int(args[args.index("--loop-minutes") + 1]) if "--loop-minutes" in args else 0
    interval = int(args[args.index("--interval") + 1]) if "--interval" in args else 300
    repo = os.environ["GITHUB_REPOSITORY"]
    checks = json.loads(Path(__file__).with_name("checks.json").read_text(encoding="utf-8"))["checks"]
    by_label = open_incidents(repo)
    names = failover.records_from_env()
    dns = failover.Config(record=",".join(names))
    dns_configs: list = []  # resolved in the first round: a Cloudflare hiccup at the start must not end the watch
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
            try:
                dns_configs = dns_configs or [failover.for_record(name) for name in names]
            except Exception as error:  # noqa: BLE001 — Cloudflare hiccup: try again next round
                print(f"failover zones failed: {type(error).__name__}: {str(error)[:200]}", file=sys.stderr)
            for cfg in dns_configs:
                try:
                    run_failover(repo, cfg, dns_state.setdefault(cfg.record, {}), by_label, relay, alive)
                except Exception as error:  # noqa: BLE001 — Cloudflare hiccup: try again next round
                    print(f"failover {cfg.record} failed: {type(error).__name__}: {str(error)[:200]}", file=sys.stderr)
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
