"""Analyze domain noise patterns in the local database."""
from __future__ import annotations

import sqlite3
from collections import Counter
from pathlib import Path

DB = Path("data/domains.db")


def main() -> None:
    conn = sqlite3.connect(DB)
    total = conn.execute("SELECT COUNT(*) FROM domains").fetchone()[0]
    print(f"Total domains: {total:,}")

    print("\nBy source:")
    for row in conn.execute(
        "SELECT source, COUNT(*) FROM domains GROUP BY source ORDER BY 2 DESC"
    ):
        print(f"  {row[0]}: {row[1]:,}")

    print("\nBy TLD:")
    for row in conn.execute(
        "SELECT tld, COUNT(*) FROM domains GROUP BY tld ORDER BY 2 DESC"
    ):
        print(f"  .{row[0]}: {row[1]:,}")

    patterns = [
        "%amazon%",
        "%aws%",
        "%cloudfront%",
        "%acm.aws%",
        "%sfdc%",
        "%azure%",
        "%googleapis%",
        "%googleusercontent%",
        "%akamai%",
        "%fastly%",
        "%cloudflare%",
        "%internal%",
        "%localhost%",
        "%.local",
        "%.corp",
        "%.lan",
        "%.home",
        "%.invalid",
        "%.test",
        "%.localdomain%",
        "%.compute.%",
        "%.elb.%",
        "%.rds.%",
        "%.vpce.%",
        "%.nip.io",
        "%.sslip.io",
        "%.xip.io",
    ]
    print("\nPattern counts:")
    for pat in patterns:
        n = conn.execute(
            "SELECT COUNT(*) FROM domains WHERE domain LIKE ?", (pat,)
        ).fetchone()[0]
        if n:
            print(f"  {pat}: {n:,}")

    print("\nSample AWS/infra domains:")
    for row in conn.execute(
        """
        SELECT domain, source, issuer_ca FROM domains
        WHERE domain LIKE '%aws%' OR domain LIKE '%amazon%' OR domain LIKE '%acm.%'
           OR domain LIKE '%cloudfront%' OR domain LIKE '%sfdc%' OR domain LIKE '%azure%'
        ORDER BY domain LIMIT 30
        """
    ):
        print(f"  {row[0]}  ({row[1]}, {row[2] or '?'})")

    print("\nLabel depth distribution (dot count):")
    depths = Counter()
    for (domain,) in conn.execute("SELECT domain FROM domains"):
        depths[domain.count(".")] += 1
    for depth in sorted(depths):
        print(f"  {depth} dots: {depths[depth]:,}")

    print("\nMost common 2nd-level labels (for .com):")
    labels = Counter()
    for (domain,) in conn.execute("SELECT domain FROM domains WHERE tld='com'"):
        parts = domain.split(".")
        if len(parts) >= 2:
            labels[parts[-2]] += 1
    for label, count in labels.most_common(20):
        print(f"  {label}: {count:,}")

    print("\nDomains with 5+ labels (deep infra):")
    for row in conn.execute(
        """
        SELECT domain, source FROM domains
        WHERE LENGTH(domain) - LENGTH(REPLACE(domain, '.', '')) >= 5
        ORDER BY RANDOM() LIMIT 25
        """
    ):
        print(f"  {row[0]}  ({row[1]})")

    print("\nTop issuers:")
    for row in conn.execute(
        "SELECT issuer_ca, COUNT(*) c FROM domains GROUP BY issuer_ca ORDER BY c DESC LIMIT 20"
    ):
        print(f"  {row[1]:,}  {row[0] or '(none)'}")

    dyingbirds = conn.execute(
        "SELECT COUNT(*) FROM domains WHERE domain LIKE '%dyingbirds%'"
    ).fetchone()[0]
    print(f"\ndyingbirds.com domains: {dyingbirds:,}")
    for row in conn.execute(
        "SELECT domain FROM domains WHERE domain LIKE '%dyingbirds%' LIMIT 10"
    ):
        print(f"  {row[0]}")

    noise_sql = """
        SELECT COUNT(*) FROM domains WHERE
          domain LIKE '%.amazonaws.com'
          OR domain LIKE '%.azure.com'
          OR domain LIKE '%dyingbirds.com'
          OR domain LIKE '%.amplifyapp.com'
          OR domain LIKE '%.cloudfront.net'
          OR domain LIKE '%.vpce.amazonaws.com'
          OR domain LIKE '%.memorydb.%'
          OR domain LIKE '%.serverless.%'
          OR domain LIKE '%.kafka.%amazonaws.com'
          OR domain LIKE '%.internal.%'
          OR domain LIKE '%.sslip.io'
          OR domain LIKE '%.nip.io'
          OR domain LIKE '%canary%amazonaws%'
          OR domain LIKE '%.mrap.accesspoint.%'
          OR domain LIKE '%.global.nonprod.connect.aws.%'
    """
    noise = conn.execute(noise_sql).fetchone()[0]
    print(f"\nHeuristic infra noise: {noise:,}/{total:,} ({100 * noise / total:.1f}%)")

    print("\nSample likely-legitimate domains (2 labels, not infra):")
    for row in conn.execute(
        """
        SELECT domain FROM domains WHERE tld='com'
          AND domain NOT LIKE '%amazon%' AND domain NOT LIKE '%aws%'
          AND domain NOT LIKE '%azure%' AND domain NOT LIKE '%dyingbirds%'
          AND domain NOT LIKE '%amplifyapp%'
          AND LENGTH(domain) - LENGTH(REPLACE(domain, '.', '')) = 1
        ORDER BY RANDOM() LIMIT 15
        """
    ):
        print(f"  {row[0]}")

    conn.close()


if __name__ == "__main__":
    main()
