# Misbar — مِسبار

**A WordPress scanner whose vulnerability database lives on your machine. No API token, no daily quota, no network during a scan, and the report is in Arabic.**

WPScan and the hosted scanners need a token and stop being useful at 25 requests a day. Misbar builds a local database from NVD and the CISA exploited-in-the-wild list once, then answers every scan from that database: 23,311 vulnerabilities and 18,294 machine-readable version ranges in 74 seconds, offline after that.

![The Arabic report from a real run](docs/report.png)

## What it does

- Reads the target the way any visitor does: one GET for the home page, then `readme.txt` and `style.css` for the components it finds.
- Works out the WordPress core version from the `generator` tag, and each plugin and theme version from its public files.
- Matches versions against NVD ranges, and marks the ones on the CISA KEV list as exploited in the wild.
- Writes one self-contained Arabic HTML report, right to left, no external assets.

## What it does not do

- No login attempt, no password guessing, no exploitation. Every request is a read.
- A plugin that is not linked from the home page is not seen. That is stated in the report rather than guessed around.
- A version it cannot read is reported as **unknown with the printed reason**, never as clean.
- A CVE that NVD describes in prose but carries no machine-readable range is reported as **unknown**, not as affected.
- A component with no matching record says so in those words: *no record here is not proof the component is safe*.

## Install

```bash
git clone https://github.com/engineerahmedmansouri-cell/misbar.git
cd misbar
./bin/misbar update     # once: builds the local database (~75 seconds, ~23k CVEs)
./bin/misbar scan https://example.com --out report.html
```

Python 3.8 or newer, standard library only. No dependencies, no virtualenv, no config file.

## Commands

| Command | What it does |
| --- | --- |
| `misbar update` | Pulls NVD (keyword `wordpress plugin` and `wordpress theme`) and the CISA KEV list into the local database. |
| `misbar scan URL` | Detects core, plugins and themes, matches them, writes the Arabic report. `--json` prints the same result as JSON. `--shallow` skips the per-component file reads. |
| `misbar stats` | Shows the database size, build time and KEV date. |

## How the matching decides

1. The version is inside an NVD range for that product: **affected**.
2. The version is outside every range: **clean**, and the report says which CVEs were checked.
3. The version could not be read: **unknown**, with the reason (a 404 on `readme.txt`, no `Stable tag`, a missing `generator` tag).
4. The CVE has no readable range: **unknown**, with the reason.
5. Nothing in the database for that product: **clean**, stated as "no record here is not proof of safety".

## Tests

```bash
python3 -m unittest discover -s tests -t .
```

27 tests, no network. The HTML parser, the version comparator, the range logic, the database matching and the report (including an injection check on the plugin slug) all run against fixtures.

## Data sources

- [NVD API 2.0](https://nvd.nist.gov/developers/vulnerabilities) — free, no key, rate-limited to 5 requests per 30 seconds, which is why the build spaces its requests.
- [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) — free JSON feed.

## License

MIT.
