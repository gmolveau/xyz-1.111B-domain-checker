#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "click>=8.1",
#     "httpx>=0.27,<1",
# ]
# ///
"""
xyz-checker — hunt for available numeric .xyz domains in the "1.111B Class".

The 1.111B Class covers every all-numeric .xyz domain from 000000.xyz to
999999999.xyz: all 6-, 7-, 8- and 9-digit numeric domains — 1,111,000,000 in
total. Far too many to scan exhaustively, so this tool works as a hunter:

  * choose what to check: explicit domain arguments, a file of domains, or a
    random sample drawn from the class
  * every result is stored in a local SQLite database (default: xyz_scans.db
    next to this script)
  * domains recorded as "registered" are never re-queried again, so over time
    each run only spends requests on unchecked or still-available domains
  * "available" (RDAP 404) is a strong signal, but reserved/premium names may
    still be blocked at the registrar — always confirm before buying

Availability is determined via RDAP, the standardised registry protocol
(default: the official .xyz registry endpoint): HTTP 200 = registered,
HTTP 404 = not present in the registry = available.

`check` is the default command, so these are equivalent:
  ./xyz_checker.py --random 100
  ./xyz_checker.py check --random 100

Examples:
  ./xyz_checker.py                            # random sample of 25 unchecked domains
  ./xyz_checker.py --random 200               # bigger random hunt
  ./xyz_checker.py --lengths 6,7 -r 50        # only sample 6- and 7-digit domains
  ./xyz_checker.py 123456 004321 999999999    # check specific domains
  ./xyz_checker.py --file candidates.txt      # domains from a file, one per line
  ./xyz_checker.py list                       # available domains found so far (no network)
  ./xyz_checker.py list --status all          # everything in the cache
  ./xyz_checker.py check --json --random 100  # machine-readable output
"""

from __future__ import annotations

import json
import random
import sqlite3
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

import click
import httpx

CLASS_LENGTHS = (6, 7, 8, 9)
CLASS_SIZE = sum(10**n for n in CLASS_LENGTHS)  # 1,111,000,000
DEFAULT_RANDOM_SAMPLE = 25

STATUS_AVAILABLE = "available"
STATUS_REGISTERED = "registered"
STATUS_UNKNOWN = "unknown"

DEFAULT_DB = Path(__file__).resolve().parent / "xyz_scans.db"
# Official .xyz registry RDAP (IANA bootstrap), used directly to avoid the
# shared rdap.org redirector's rate limits. rdap.org still works via --rdap.
DEFAULT_RDAP_TEMPLATE = "https://rdap.centralnic.com/xyz/domain/{domain}"

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    domain      TEXT PRIMARY KEY,
    status      TEXT NOT NULL CHECK (status IN ('available', 'registered', 'unknown')),
    http_code   INTEGER,
    checked_at  TEXT NOT NULL
);
"""


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


# --------------------------------------------------------------------------- #
# Domain helpers
# --------------------------------------------------------------------------- #


def normalize_domain(raw: str) -> str:
    """Accept '123456' or '123456.xyz' and return the canonical '123456.xyz'."""
    label = raw.strip().lower().removesuffix(".xyz").strip(".")
    if not label or not label.isdigit() or len(label) not in CLASS_LENGTHS:
        raise ValueError(
            f"{raw!r} is not a 1.111B-class domain "
            f"(expected {min(CLASS_LENGTHS)}-{max(CLASS_LENGTHS)} digits, e.g. 123456 or 123456.xyz)"
        )
    return f"{label}.xyz"


def parse_lengths(spec: str) -> list[int]:
    """Parse a lengths spec like '7', '6,7' or '6-8' into a sorted list."""
    lengths: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, _, hi = part.partition("-")
            try:
                a, b = int(lo), int(hi)
            except ValueError as exc:
                raise ValueError(f"invalid lengths spec {spec!r}") from exc
            if not (min(CLASS_LENGTHS) <= a <= b <= max(CLASS_LENGTHS)):
                raise ValueError(f"invalid lengths range {part!r} (allowed: 6-9)")
            lengths.update(range(a, b + 1))
        else:
            try:
                n = int(part)
            except ValueError as exc:
                raise ValueError(f"invalid lengths spec {spec!r}") from exc
            if n not in CLASS_LENGTHS:
                raise ValueError(f"length {n} is outside the class (allowed: {list(CLASS_LENGTHS)})")
            lengths.add(n)
    if not lengths:
        raise ValueError(f"empty lengths spec {spec!r}")
    return sorted(lengths)


def random_domains(count: int, lengths: list[int], cache: dict[str, dict]) -> list[str]:
    """Draw `count` unique random class domains, uniformly per digit length.

    Domains already known to be registered are excluded (never re-scanned);
    unknown/failed checks stay in the pool so they are retried on later runs.
    """
    picked: set[str] = set()
    attempts = 0
    limit = max(count * 20, 1000)
    while len(picked) < count and attempts < limit:
        attempts += 1
        n = random.choice(lengths)
        label = str(random.randint(0, 10**n - 1)).zfill(n)
        domain = f"{label}.xyz"
        if cache.get(domain, {}).get("status") != STATUS_REGISTERED:
            picked.add(domain)
    return sorted(picked, key=lambda d: (len(d), d))


# --------------------------------------------------------------------------- #
# Database
# --------------------------------------------------------------------------- #


def open_db(path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(path)
    conn.execute(SCHEMA)
    conn.commit()
    return conn


def load_cache(conn: sqlite3.Connection) -> dict[str, dict]:
    rows = conn.execute("SELECT domain, status, http_code, checked_at FROM scans").fetchall()
    return {row[0]: {"status": row[1], "http_code": row[2], "checked_at": row[3]} for row in rows}


def save_result(conn: sqlite3.Connection, domain: str, status: str, http_code: int | None) -> None:
    conn.execute(
        """
        INSERT INTO scans (domain, status, http_code, checked_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(domain) DO UPDATE
            SET status = excluded.status,
                http_code = excluded.http_code,
                checked_at = excluded.checked_at
        """,
        (domain, status, http_code, utc_now_iso()),
    )
    conn.commit()


def cache_stats(conn: sqlite3.Connection) -> dict[str, int]:
    rows = conn.execute("SELECT status, COUNT(*) FROM scans GROUP BY status").fetchall()
    stats = {STATUS_AVAILABLE: 0, STATUS_REGISTERED: 0, STATUS_UNKNOWN: 0}
    stats.update(dict(rows))
    return stats


def cached_available(conn: sqlite3.Connection) -> list[str]:
    rows = conn.execute(
        "SELECT domain FROM scans WHERE status = ? ORDER BY LENGTH(domain), domain",
        (STATUS_AVAILABLE,),
    ).fetchall()
    return [row[0] for row in rows]


# --------------------------------------------------------------------------- #
# RDAP checking
# --------------------------------------------------------------------------- #


def check_domain(client: httpx.Client, domain: str, rdap_template: str, retries: int = 4) -> tuple[str, int | None]:
    """Return (status, http_code). Never raises."""
    url = rdap_template.format(domain=domain)
    code: int | None = None
    for attempt in range(1, retries + 1):
        try:
            resp = client.get(url)
        except httpx.HTTPError:
            code = None
        else:
            code = resp.status_code
            if code == 200:
                return STATUS_REGISTERED, code
            if code == 404:
                return STATUS_AVAILABLE, code
            if code == 429 or 500 <= code < 600:
                pass  # transient: retry with backoff below
            else:
                return STATUS_UNKNOWN, code
            if code == 429:
                # Honour the server's Retry-After if provided (bounded).
                try:
                    delay = min(float(resp.headers.get("Retry-After", 0)), 30)
                except ValueError:
                    delay = 0
                time.sleep(max(delay, min(2**attempt, 8) + random.random()))
                continue
        time.sleep(min(2**attempt, 8) + random.random())
    return STATUS_UNKNOWN, code


def domain_status_color(status: str | None, text: str) -> str:
    if not sys.stdout.isatty():
        return text
    colors = {
        STATUS_AVAILABLE: "\033[32m",   # green
        STATUS_REGISTERED: "\033[90m",  # bright black / grey
        STATUS_UNKNOWN: "\033[33m",     # yellow
    }
    return f"{colors.get(status or '', '')}{text}\033[0m"


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #


class DefaultGroup(click.Group):
    """A click group that routes missing or unknown subcommands to a default one.

    Makes `xyz_checker.py [options] [domains]...` behave like
    `xyz_checker.py check [options] [domains]...`, while real subcommands
    such as `list` keep working normally.
    """

    def __init__(self, *args, default: str, **kwargs):
        super().__init__(*args, **kwargs)
        self.default_command = default

    def parse_args(self, ctx: click.Context, args: list[str]) -> list[str]:
        if args and (args[0] in self.commands or args[0] in ("-h", "--help")):
            return super().parse_args(ctx, args)
        return super().parse_args(ctx, [self.default_command, *args])


@click.group(cls=DefaultGroup, default="check", context_settings={"help_option_names": ["-h", "--help"]})
def cli() -> None:
    """Hunt for available numeric .xyz domains in the "1.111B Class"
    (000000.xyz … 999999999.xyz — all 6-9 digit numeric domains).

    Results are cached in a local SQLite database so domains known to be
    registered are never re-checked.
    """


@cli.command("check")
@click.argument("domains", nargs=-1, metavar="[DOMAIN]...")
@click.option("--random", "-r", "random_count", type=click.IntRange(min=0), metavar="N",
              help=f"Check N random unchecked domains from the class (default: {DEFAULT_RANDOM_SAMPLE} when no domains are given).")
@click.option("--lengths", default="6-9", show_default=True,
              help="Digit lengths to sample from: '7', '6,7' or '6-8' (uniform per length).")
@click.option("--file", "-f", "input_file", type=click.File("r"),
              help="File with domains to check, one per line ('-' for stdin, '#' comments allowed).")
@click.option("--available-only", "-a", "available_only", is_flag=True,
              help="Print only available domains, one per line (with no other selection: dump the cache, no network).")
@click.option("--json", "as_json", is_flag=True, help="Print machine-readable JSON output.")
@click.option("--force", is_flag=True, help="Re-check explicitly given domains even if cached as registered.")
@click.option("--db", "db_path", type=click.Path(path_type=Path), default=DEFAULT_DB, show_default=True,
              help="Path to the SQLite cache.")
@click.option("--concurrency", type=click.IntRange(min=1), default=8, show_default=True,
              help="Number of parallel RDAP requests.")
@click.option("--timeout", type=float, default=15.0, show_default=True, help="Per-request timeout in seconds.")
@click.option("--rdap", "rdap_template", default=DEFAULT_RDAP_TEMPLATE, show_default=True,
              help="RDAP URL template with a {domain} placeholder.")
def check(
    domains: tuple[str, ...],
    random_count: int | None,
    lengths: str,
    input_file,
    available_only: bool,
    as_json: bool,
    force: bool,
    db_path: Path,
    concurrency: int,
    timeout: float,
    rdap_template: str,
) -> None:
    """Check availability of 1.111B-class domains via RDAP.

    With no DOMAIN arguments, checks a random sample of unchecked domains
    from the class (see --random).
    """
    try:
        lengths = parse_lengths(lengths)
    except ValueError as exc:
        raise click.BadParameter(str(exc), param_hint="'--lengths'") from exc

    raw_domains = list(domains)
    if input_file is not None:
        raw_domains.extend(line.strip() for line in input_file.read().splitlines() if line.strip() and not line.strip().startswith("#"))

    try:
        wanted = [normalize_domain(d) for d in raw_domains]
    except ValueError as exc:
        raise click.BadParameter(str(exc)) from exc
    wanted = list(dict.fromkeys(wanted))  # dedupe, keep order

    conn = open_db(db_path)
    cache = load_cache(conn)

    # Decide what to check in this run.
    if wanted:
        to_check = [d for d in wanted if force or cache.get(d, {}).get("status") != STATUS_REGISTERED]
    elif random_count is not None:
        to_check = random_domains(random_count, lengths, cache)
    elif available_only or as_json:
        to_check = []  # pure cache dump
    else:
        to_check = random_domains(DEFAULT_RANDOM_SAMPLE, lengths, cache)

    skipped = len(wanted) - len(to_check) if wanted else 0
    verbose = not as_json and not available_only

    if verbose:
        click.echo(f"Class   : 1.111B — all 6-9 digit numeric .xyz ({CLASS_SIZE:,} domains)")
        click.echo(f"Database: {db_path}")
        if wanted:
            click.echo(f"Domains : {len(wanted)} given | to check: {len(to_check)} | skipped (cached, registered): {skipped}")
        else:
            click.echo(f"Sample  : {len(to_check)} random unchecked domains, lengths {lengths}")
        click.echo()

    results: dict[str, dict] = {d: {**cache.get(d, {}), "source": "cached"} for d in to_check}
    results.update({d: {**cache[d], "source": "cached"} for d in wanted if d in cache and d not in results})

    if to_check:
        with httpx.Client(
            timeout=timeout,
            follow_redirects=True,
            headers={"User-Agent": "xyz-checker/1.0 (uv script)"},
        ) as client:
            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                futures = {pool.submit(check_domain, client, d, rdap_template): d for d in to_check}
                done = 0
                for fut in as_completed(futures):
                    domain = futures[fut]
                    status, code = fut.result()
                    save_result(conn, domain, status, code)
                    results[domain] = {"status": status, "http_code": code, "checked_at": utc_now_iso(), "source": "live"}
                    done += 1
                    if verbose:
                        mark = {STATUS_AVAILABLE: "✓", STATUS_REGISTERED: "·", STATUS_UNKNOWN: "?"}[status]
                        line = f"  [{done:>4}/{len(to_check)}] {mark} {domain:<14} {status}"
                        if status == STATUS_UNKNOWN:
                            line += f" (http {code})"
                        click.echo(domain_status_color(status, line))

    available_now = sorted(
        (d for d, r in results.items() if r.get("status") == STATUS_AVAILABLE),
        key=lambda d: (len(d), d),
    )
    stats = cache_stats(conn)
    checked_total = sum(stats.values())

    if available_only:
        for d in cached_available(conn):
            click.echo(d)
    elif as_json:
        click.echo(json.dumps(
            {
                "class": {"name": "1.111B", "lengths": list(CLASS_LENGTHS), "size": CLASS_SIZE},
                "checked_at": utc_now_iso(),
                "database": str(db_path),
                "cache": {
                    "available": stats[STATUS_AVAILABLE],
                    "registered": stats[STATUS_REGISTERED],
                    "unknown": stats[STATUS_UNKNOWN],
                    "total": checked_total,
                    "coverage": checked_total / CLASS_SIZE,
                },
                "domains": [
                    {"domain": d, **results[d]} for d in sorted(results, key=lambda d: (len(d), d))
                ],
            },
            indent=2,
        ))
    else:
        click.echo()
        click.echo(f"{'Domain':<14} {'Status':<12} {'Last checked':<22} Source")
        click.echo("-" * 64)
        for d in sorted(results, key=lambda d: (len(d), d)):
            r = results[d]
            status = r.get("status", "never checked")
            checked = r.get("checked_at", "-")
            source = r.get("source", "-")
            click.echo(domain_status_color(r.get("status"), f"{d:<14} {status:<12} {checked:<22} {source}"))
        if skipped:
            click.echo(f"(+{skipped} given domains skipped: already cached as registered)")
        click.echo("-" * 64)
        click.echo(
            f"Cache: {stats[STATUS_AVAILABLE]:,} available · "
            f"{stats[STATUS_REGISTERED]:,} registered · "
            f"{stats[STATUS_UNKNOWN]:,} unknown — "
            f"{checked_total:,} checked ({checked_total / CLASS_SIZE:.6%} of the class)"
        )
        if available_now:
            click.echo("Available this run: " + ", ".join(available_now))

    conn.close()


@cli.command("list")
@click.option("--status", "status_filter",
              type=click.Choice([STATUS_AVAILABLE, STATUS_REGISTERED, STATUS_UNKNOWN, "all"], case_sensitive=False),
              default=STATUS_AVAILABLE, show_default=True, callback=lambda _c, _p, v: v.lower(),
              help="Which cached results to list.")
@click.option("--limit", "-n", type=click.IntRange(min=1), metavar="N", help="Show at most N entries.")
@click.option("--json", "as_json", is_flag=True, help="Output JSON instead of plain text.")
@click.option("--db", "db_path", type=click.Path(path_type=Path), default=DEFAULT_DB, show_default=True,
              help="Path to the SQLite cache.")
def list_cmd(status_filter: str, limit: int | None, as_json: bool, db_path: Path) -> None:
    """List domains from the local cache without any network requests.

    By default lists the available domains found so far, shortest first.
    """
    query = "SELECT domain, status, http_code, checked_at FROM scans"
    params: list = []
    if status_filter != "all":
        query += " WHERE status = ?"
        params.append(status_filter)
    query += " ORDER BY LENGTH(domain), domain"
    if limit is not None:
        query += " LIMIT ?"
        params.append(limit)

    conn = open_db(db_path)
    rows = conn.execute(query, params).fetchall()
    conn.close()

    if as_json:
        click.echo(json.dumps(
            [{"domain": r[0], "status": r[1], "http_code": r[2], "checked_at": r[3]} for r in rows],
            indent=2,
        ))
    elif status_filter == STATUS_AVAILABLE:
        for row in rows:
            click.echo(row[0])
    else:
        click.echo(f"{'Domain':<14} {'Status':<12} {'Last checked':<22}")
        click.echo("-" * 50)
        for row in rows:
            click.echo(domain_status_color(row[1], f"{row[0]:<14} {row[1]:<12} {row[3]:<22}"))
        click.echo(f"({len(rows)} domain{'s' if len(rows) != 1 else ''})")


if __name__ == "__main__":
    try:
        cli()
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        raise SystemExit(130)
