#!/usr/bin/env python3
"""
security_logger.py — Optional Python security audit log analyser
================================================================
Run this as a standalone script or cron job to analyse the
login_attempts table and alert on suspicious patterns.

Usage:
    python3 security_logger.py --host 127.0.0.1 --db secure_auth \
        --user root --password '' --report

Requirements:
    pip install mysql-connector-python
"""

import argparse
import datetime
import json
import sys
from collections import defaultdict

# Optional: install with  pip install mysql-connector-python
try:
    import mysql.connector
    MYSQL_AVAILABLE = True
except ImportError:
    MYSQL_AVAILABLE = False


# ============================================================
# Thresholds for alerting
# ============================================================
ALERT_ATTEMPTS_PER_IP         = 20   # More than this from one IP in 1 hour → alert
ALERT_ATTEMPTS_PER_IDENTIFIER = 10   # More than this for one username/email in 1 hour → alert
WINDOW_HOURS                  = 1


def connect(host, port, db, user, password):
    """Return a MySQL connection using the provided credentials."""
    if not MYSQL_AVAILABLE:
        print("[ERROR] mysql-connector-python is not installed.")
        print("        Run: pip install mysql-connector-python")
        sys.exit(1)

    return mysql.connector.connect(
        host=host,
        port=port,
        database=db,
        user=user,
        password=password,
        charset='utf8mb4',
        use_pure=True,
    )


def fetch_recent_attempts(cursor, window_hours: int) -> list[dict]:
    """Fetch login attempts within the last `window_hours` hours."""
    since = datetime.datetime.utcnow() - datetime.timedelta(hours=window_hours)
    cursor.execute(
        """
        SELECT identifier, ip_address, attempted_at
          FROM login_attempts
         WHERE attempted_at >= %s
         ORDER BY attempted_at DESC
        """,
        (since,)
    )
    return [
        {"identifier": row[0], "ip": row[1], "at": row[2].isoformat()}
        for row in cursor.fetchall()
    ]


def analyse(attempts: list[dict]) -> dict:
    """
    Identify suspicious patterns:
    - IPs with too many attempts
    - Identifiers targeted too many times
    """
    by_ip         = defaultdict(list)
    by_identifier = defaultdict(list)

    for a in attempts:
        by_ip[a["ip"]].append(a)
        by_identifier[a["identifier"]].append(a)

    alerts = []

    for ip, rows in by_ip.items():
        if len(rows) >= ALERT_ATTEMPTS_PER_IP:
            alerts.append({
                "type":      "HIGH_VOLUME_IP",
                "ip":        ip,
                "count":     len(rows),
                "first_seen": rows[-1]["at"],
                "last_seen":  rows[0]["at"],
            })

    for ident, rows in by_identifier.items():
        if len(rows) >= ALERT_ATTEMPTS_PER_IDENTIFIER:
            alerts.append({
                "type":       "TARGETED_IDENTIFIER",
                "identifier": ident,
                "count":      len(rows),
                "first_seen": rows[-1]["at"],
                "last_seen":  rows[0]["at"],
            })

    return {
        "window_hours":   WINDOW_HOURS,
        "total_attempts": len(attempts),
        "unique_ips":     len(by_ip),
        "alerts":         alerts,
        "generated_at":   datetime.datetime.utcnow().isoformat() + "Z",
    }


def print_report(report: dict) -> None:
    """Pretty-print the security report to stdout."""
    print("=" * 60)
    print("  SECURE-AUTH  |  Security Audit Report")
    print("=" * 60)
    print(f"  Generated : {report['generated_at']}")
    print(f"  Window    : last {report['window_hours']} hour(s)")
    print(f"  Attempts  : {report['total_attempts']}")
    print(f"  Unique IPs: {report['unique_ips']}")
    print()

    if not report["alerts"]:
        print("  ✅  No suspicious activity detected.")
    else:
        print(f"  ⚠️   {len(report['alerts'])} alert(s) found:\n")
        for a in report["alerts"]:
            if a["type"] == "HIGH_VOLUME_IP":
                print(f"  [HIGH_VOLUME_IP]")
                print(f"    IP      : {a['ip']}")
                print(f"    Attempts: {a['count']} in window")
                print(f"    Range   : {a['first_seen']}  →  {a['last_seen']}")
            elif a["type"] == "TARGETED_IDENTIFIER":
                print(f"  [TARGETED_IDENTIFIER]")
                print(f"    Target  : {a['identifier']}")
                print(f"    Attempts: {a['count']} in window")
                print(f"    Range   : {a['first_seen']}  →  {a['last_seen']}")
            print()

    print("=" * 60)


def purge_old_attempts(cursor, conn, older_than_days: int = 7) -> int:
    """Remove attempt records older than N days to keep the table small."""
    cutoff = datetime.datetime.utcnow() - datetime.timedelta(days=older_than_days)
    cursor.execute("DELETE FROM login_attempts WHERE attempted_at < %s", (cutoff,))
    conn.commit()
    return cursor.rowcount


# ============================================================
# CLI entry point
# ============================================================
def main():
    parser = argparse.ArgumentParser(description="SecureAuth security log analyser")
    parser.add_argument("--host",     default="127.0.0.1")
    parser.add_argument("--port",     type=int, default=3306)
    parser.add_argument("--db",       default="secure_auth")
    parser.add_argument("--user",     default="root")
    parser.add_argument("--password", default="")
    parser.add_argument("--report",   action="store_true", help="Print security report")
    parser.add_argument("--json",     action="store_true", help="Output as JSON")
    parser.add_argument("--purge",    action="store_true", help="Purge attempts older than 7 days")
    args = parser.parse_args()

    conn   = connect(args.host, args.port, args.db, args.user, args.password)
    cursor = conn.cursor()

    if args.purge:
        deleted = purge_old_attempts(cursor, conn)
        print(f"[INFO] Purged {deleted} old login attempt record(s).")

    attempts = fetch_recent_attempts(cursor, WINDOW_HOURS)
    report   = analyse(attempts)

    if args.json:
        print(json.dumps(report, indent=2))
    elif args.report:
        print_report(report)
    else:
        parser.print_help()

    cursor.close()
    conn.close()


if __name__ == "__main__":
    main()
