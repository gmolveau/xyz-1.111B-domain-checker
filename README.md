# xyz-1-111-domains-checker

Find available [`.xyz`](https://gen.xyz/) domains in the **1.111B Class** — every
all-numeric domain from `000000.xyz` to `999999999.xyz` (all 6-, 7-, 8- and
9-digit numeric domains, ~1.1 billion in total), typically around $1/year.

Inspired by [Gowtham's blog post on the 1.111B Class](https://gowtham.dev/blog/1-111-class.html).

## How it works

Since the class is far too large to scan exhaustively, the script works as a
hunter: check specific domains or draw random samples, and availability is
determined via RDAP (404 = available, 200 = registered). Results are cached in
a local SQLite database (`xyz_scans.db`), and domains known to be registered
are **never re-checked**, so each run only spends requests on unchecked or
still-available domains.

## Usage

Requires [uv](https://docs.astral.sh/uv/) — the script is self-contained and
resolves its own dependencies (`click`, `httpx`) on first run.

```sh
./xyz_checker.py                            # check a random sample of 25 unchecked domains
./xyz_checker.py --random 200               # bigger random hunt
./xyz_checker.py --lengths 6,7 -r 50        # only sample 6- and 7-digit domains
./xyz_checker.py 123456 004321              # check specific domains
./xyz_checker.py --file candidates.txt      # domains from a file, one per line
./xyz_checker.py list                       # list available domains found so far (no network)
./xyz_checker.py list --status all          # everything in the cache
./xyz_checker.py list --json                # machine-readable output
```

`check` is the default command; run `./xyz_checker.py --help` for all options.

> Note: "available" (RDAP 404) is a strong signal, but a few reserved/premium
> names may still be blocked at the registrar — always confirm before buying.
