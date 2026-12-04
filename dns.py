"""Move one thredium.app A record between the old and the new main server (workflow dns.yml).

  python3 dns.py list            — A/AAAA/CNAME records; known addresses shown as relay/old-main/new-main
  python3 dns.py set NAME old|new — change the content of exactly one A record NAME (proxied flag and TTL kept)
  python3 dns.py replace NAME old|new — socium.tools only: parking A/AAAA/CNAME of NAME -> a main server
  python3 dns.py create NAME old|new — new proxied A record NAME (refused if the name has any record)
  python3 dns.py delete NAME      — remove the A/AAAA/CNAME records of one retired subdomain (MX/TXT stay)
  python3 dns.py licence NAME     — a licence name's first record: non-proxied A NAME -> relay, TTL 300 (refused if the
                                    name has any record); failover.py manages it afterwards (owner 2026-12-04)

Guards: only names in the zone thredium.app, never a licence name (failover.py owns them), only A records that
currently point at the other known main-server address. Secrets: CLOUDFLARE_DNS_TOKEN, CLOUDFLARE_ZONE_ID,
FAILOVER_PRIMARY_IP (relay), OLD_MAIN_IP, NEW_MAIN_IP.
"""
from __future__ import annotations

import os
import sys

import failover

ZONE = failover.ZONE
ZONES = failover.ZONES
# Names `delete` never touches: the sites, cabinets, store and the Socium admin (and licences, guarded separately).
KEEP = {"thredium.app", "www.thredium.app", "app.thredium.app", "socium.tools", "www.socium.tools", "app.socium.tools",
        "market.socium.tools", "admin.socium.tools"}


zone_id = failover.zone_id


def label(ip: str) -> str:
    names = {os.environ.get("FAILOVER_PRIMARY_IP"): "relay", os.environ.get("OLD_MAIN_IP"): "old-main",
             os.environ.get("NEW_MAIN_IP"): "new-main"}
    return names.get(ip, "other")


def main() -> int:
    cfg = failover.Config(record="")
    zone = os.environ.get("INPUT_ZONE") or ZONE
    if zone not in ZONES:
        print(f"refused: zone {zone}")
        return 1
    if not (cfg.token and cfg.zone and os.environ.get("OLD_MAIN_IP") and os.environ.get("NEW_MAIN_IP")):
        print("secrets missing")
        return 1
    cfg.zone = zone_id(cfg, zone)
    print(f"zone {zone}")
    if sys.argv[1:2] == ["list"]:
        rows = failover.cloudflare(cfg, "GET", "/dns_records?per_page=500") or []
        for row in sorted(rows, key=lambda r: (r["name"], r["type"])):
            if row["type"] in ("A", "AAAA", "CNAME"):
                shown = label(row["content"]) if row["type"] == "A" else row["content"]
                print(f"{row['type']:5} {row['name']:40} {shown:12} proxied={row['proxied']} ttl={row['ttl']}")
        return 0
    if len(sys.argv) == 4 and sys.argv[1] == "set" and sys.argv[3] in ("old", "new"):
        name, side = sys.argv[2].strip().lower(), sys.argv[3]
        if not (name == zone or name.endswith("." + zone)) or name in failover.LICENCE_HOSTS:
            print(f"refused: {name}")
            return 1
        want = os.environ["NEW_MAIN_IP" if side == "new" else "OLD_MAIN_IP"]
        other = os.environ["OLD_MAIN_IP" if side == "new" else "NEW_MAIN_IP"]
        rows = failover.a_records(cfg, name)
        if len(rows) != 1:
            print(f"refused: {len(rows)} A records for {name}")
            return 1
        row = rows[0]
        if row["content"] == want:
            print(f"{name}: already {side}-main")
            return 0
        if row["content"] != other:
            print(f"refused: {name} points at {label(row['content'])}, not the other main server")
            return 1
        failover.cloudflare(cfg, "PATCH", f"/dns_records/{row['id']}", {"content": want})
        after = failover.a_records(cfg, name)[0]
        print(f"{name}: {label(row['content'])} -> {label(after['content'])} (proxied={after['proxied']})")
        return 0 if after["content"] == want else 1
    if len(sys.argv) == 4 and sys.argv[1] == "create" and sys.argv[3] in ("old", "new"):
        # New proxied A record at one of the two main servers; refuses if any record of that name exists.
        name, side = sys.argv[2].strip().lower(), sys.argv[3]
        if not (name == zone or name.endswith("." + zone)) or name in failover.LICENCE_HOSTS:
            print(f"refused: {name}")
            return 1
        import urllib.parse
        existing = failover.cloudflare(cfg, "GET", f"/dns_records?name={urllib.parse.quote(name)}") or []
        if existing:
            print(f"refused: {name} already has {[r['type'] for r in existing]}")
            return 1
        want = os.environ["NEW_MAIN_IP" if side == "new" else "OLD_MAIN_IP"]
        failover.cloudflare(cfg, "POST", "/dns_records", {"type": "A", "name": name, "content": want, "ttl": 1,
                                                       "proxied": True, "comment": "socium-status dns.py"})
        row = failover.a_records(cfg, name)[0]
        print(f"{name}: created -> {label(row['content'])} (proxied={row['proxied']})")
        return 0
    if len(sys.argv) == 4 and sys.argv[1] == "replace" and sys.argv[3] in ("old", "new"):
        # socium.tools only: drop the registrar's parking A/AAAA/CNAME of NAME and point it at a main server.
        name, side = sys.argv[2].strip().lower(), sys.argv[3]
        if zone != "socium.tools" or not (name == zone or name.endswith("." + zone)) or name in failover.LICENCE_HOSTS:
            print(f"refused: replace works only inside socium.tools, never on a licence name ({name})")
            return 1
        import urllib.parse
        rows = failover.cloudflare(cfg, "GET", f"/dns_records?name={urllib.parse.quote(name)}") or []
        rows = [r for r in rows if r["type"] in ("A", "AAAA", "CNAME")]  # MX/TXT of the same name stay
        for r in rows:
            failover.cloudflare(cfg, "DELETE", f"/dns_records/{r['id']}")
            print(f"{name}: removed {r['type']} {label(r['content']) if r['type'] == 'A' else r['content']}")
        want = os.environ["NEW_MAIN_IP" if side == "new" else "OLD_MAIN_IP"]
        failover.cloudflare(cfg, "POST", "/dns_records", {"type": "A", "name": name, "content": want, "ttl": 1,
                                                       "proxied": True, "comment": "socium-status dns.py"})
        print(f"{name}: created -> {label(failover.a_records(cfg, name)[0]['content'])} (proxied)")
        return 0
    if len(sys.argv) in (3, 4) and sys.argv[1] == "delete":  # the workflow also passes the side; unused here
        # A retired subdomain (owner 2026-11-27: admin.thredium.app — Admin lives on admin.socium.tools only).
        name = sys.argv[2].strip().lower()
        if not name.endswith("." + zone) or name in KEEP or name in failover.LICENCE_HOSTS:
            print(f"refused: {name}")
            return 1
        import urllib.parse
        rows = failover.cloudflare(cfg, "GET", f"/dns_records?name={urllib.parse.quote(name)}") or []
        rows = [r for r in rows if r["type"] in ("A", "AAAA", "CNAME")]
        if not rows:
            print(f"{name}: no A/AAAA/CNAME record")
            return 0
        for r in rows:
            failover.cloudflare(cfg, "DELETE", f"/dns_records/{r['id']}")
            print(f"{name}: removed {r['type']} {label(r['content']) if r['type'] == 'A' else r['content']}")
        return 0
    if len(sys.argv) in (3, 4) and sys.argv[1] == "licence":  # the workflow also passes the side; unused here
        # The licence server's new name (owner 2026-12-04): its own record, at the relay, never proxied.
        name = sys.argv[2].strip().lower()
        relay = os.environ.get("FAILOVER_PRIMARY_IP", "")
        if name not in failover.LICENCE_HOSTS or failover.zone_of(name) != zone or not relay:
            print(f"refused: {name} (a licence name in zone {zone}, relay address set)")
            return 1
        import urllib.parse
        existing = failover.cloudflare(cfg, "GET", f"/dns_records?name={urllib.parse.quote(name)}") or []
        if existing:
            print(f"refused: {name} already has {[r['type'] for r in existing]}")
            return 1
        failover.cloudflare(cfg, "POST", "/dns_records", {"type": "A", "name": name, "content": relay, "ttl": 300,
                                                       "proxied": False, "comment": "socium-status dns.py licence"})
        row = failover.a_records(cfg, name)[0]
        print(f"{name}: created -> {label(row['content'])} (proxied={row['proxied']}, ttl={row['ttl']})")
        return 0 if row["content"] == relay and not row["proxied"] else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
