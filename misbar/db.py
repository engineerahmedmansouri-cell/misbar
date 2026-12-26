"""القاعدة المحلية: بتتبني مرة من NVD وCISA، وبعد كده الفحص بيشتغل من غير شبكة."""

from __future__ import annotations

import os
import sqlite3

from .sources import kev, nvd

SCHEMA = """
CREATE TABLE IF NOT EXISTS cves (
    id TEXT PRIMARY KEY,
    published TEXT,
    cvss REAL,
    severity TEXT,
    summary_en TEXT,
    url TEXT,
    kev INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS cpe_ranges (
    cve_id TEXT NOT NULL,
    vendor TEXT,
    product TEXT,
    exact_version TEXT,
    version_start TEXT,
    version_start_incl INTEGER,
    version_end TEXT,
    version_end_incl INTEGER,
    vulnerable INTEGER
);
CREATE INDEX IF NOT EXISTS idx_cpe_product ON cpe_ranges(product);
CREATE INDEX IF NOT EXISTS idx_cpe_cve ON cpe_ranges(cve_id);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""

DEFAULT_DB = os.path.join(
    os.environ.get("XDG_DATA_HOME", os.path.expanduser("~/.local/share")), "misbar", "misbar.db"
)


def connect(path=None):
    path = path or DEFAULT_DB
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.executescript(SCHEMA)
    return connection


def _store_cve(connection, cve, kev_ids):
    cve_id = cve.get("id")
    if not cve_id:
        return False
    score, severity = nvd.severity_of(cve)
    connection.execute(
        "INSERT OR REPLACE INTO cves (id, published, cvss, severity, summary_en, url, kev)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            cve_id,
            cve.get("published") or "",
            score,
            severity,
            nvd.english_summary(cve),
            f"https://nvd.nist.gov/vuln/detail/{cve_id}",
            1 if cve_id in kev_ids else 0,
        ),
    )
    connection.execute("DELETE FROM cpe_ranges WHERE cve_id = ?", (cve_id,))
    for entry in nvd.cpe_ranges(cve):
        connection.execute(
            "INSERT INTO cpe_ranges (cve_id, vendor, product, exact_version, version_start,"
            " version_start_incl, version_end, version_end_incl, vulnerable)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                cve_id,
                entry["vendor"],
                entry["product"],
                entry["exact"],
                entry["start"],
                1 if entry["start_incl"] else 0,
                entry["end"],
                1 if entry["end_incl"] else 0,
                1 if entry["vulnerable"] else 0,
            ),
        )
    return True


def build(path=None, keywords=("wordpress plugin", "wordpress theme"), max_pages=15, opener=None, progress=None):
    """يسحب NVD لكل كلمة مفتاحية ويخزنها. بيرجع إحصائية بسيطة."""
    connection = connect(path)
    kev_ids, kev_date = kev.fetch_kev(opener=opener)
    stored = 0
    for keyword in keywords:
        for cve in nvd.iter_cves(keyword, max_pages=max_pages, opener=opener, progress=progress):
            if _store_cve(connection, cve, kev_ids):
                stored += 1
        connection.commit()
    connection.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('kev_date', ?)", (kev_date,)
    )
    connection.execute(
        "INSERT OR REPLACE INTO meta (key, value) VALUES ('built_at', datetime('now'))"
    )
    connection.commit()
    total = connection.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
    connection.close()
    return {"stored": stored, "total": total, "kev": len(kev_ids), "kev_date": kev_date}


def stats(path=None):
    connection = connect(path)
    row = connection.execute(
        "SELECT (SELECT COUNT(*) FROM cves) AS cves,"
        " (SELECT COUNT(*) FROM cpe_ranges) AS ranges,"
        " (SELECT COUNT(*) FROM cves WHERE kev = 1) AS kev,"
        " (SELECT value FROM meta WHERE key = 'built_at') AS built_at,"
        " (SELECT value FROM meta WHERE key = 'kev_date') AS kev_date"
    ).fetchone()
    connection.close()
    return dict(row)


def cves_for_product(path, product_names, limit=200):
    """كل الثغرات اللي نطاقاتها فيها اسم منتج من الأسماء المعطاة."""
    if not product_names:
        return []
    connection = connect(path)
    placeholders = ",".join("?" for _ in product_names)
    rows = connection.execute(
        f"SELECT c.id, c.cvss, c.severity, c.summary_en, c.url, c.kev, c.published,"
        f" r.exact_version, r.version_start, r.version_start_incl, r.version_end,"
        f" r.version_end_incl, r.product"
        f" FROM cpe_ranges r JOIN cves c ON c.id = r.cve_id"
        f" WHERE r.product IN ({placeholders}) AND r.vulnerable = 1"
        f" ORDER BY c.cvss DESC LIMIT ?",
        (*product_names, limit),
    ).fetchall()
    connection.close()
    return [dict(row) for row in rows]


def cves_mentioning(path, slug, limit=50):
    """الثغرات اللي وصفها الإنجليزي بيذكر الاسم، لما مفيش نطاق إصدار مقروء."""
    if not slug:
        return []
    words = slug.replace("-", " ").replace("_", " ")
    connection = connect(path)
    rows = connection.execute(
        "SELECT id, cvss, severity, summary_en, url, kev, published FROM cves"
        " WHERE lower(summary_en) LIKE ? ORDER BY cvss DESC LIMIT ?",
        (f"%{words.lower()}%", limit),
    ).fetchall()
    connection.close()
    return [dict(row) for row in rows]
