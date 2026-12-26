"""واجهة سطر الأوامر: update لبناء القاعدة، scan للفحص، stats لحالة القاعدة."""

from __future__ import annotations

import argparse
import json
import sys

from . import __version__, db, detect, match, report


def _progress(start, total, got):
    total = total or "?"
    print(f"  ... {start + got}/{total}", file=sys.stderr)


def command_update(args):
    print("سحب الثغرات من NVD (مجاني، من غير مفتاح، وبتباعد بين الطلبات)...", file=sys.stderr)
    result = db.build(path=args.db, max_pages=args.pages, progress=_progress)
    print(
        f"خلصت: {result['total']} ثغرة في القاعدة، منها {result['kev']} على قائمة CISA "
        f"(القائمة بتاريخ {result['kev_date'] or 'غير معروف'})."
    )
    return 0


def command_scan(args):
    stats = db.stats(args.db)
    if not stats.get("cves"):
        print(
            "القاعدة فاضية. شغّل: misbar update  (مرة واحدة، وبعدها الفحص بيشتغل من غير شبكة).",
            file=sys.stderr,
        )
        return 2
    detected = detect.detect(args.url, deep=not args.shallow)
    if not detected.get("ok"):
        print(f"تعذر الفحص: {detected.get('reason')}", file=sys.stderr)
        return 2
    result = match.scan_result(args.db, detected)
    if args.json:
        payload = {
            "target": detected["url"],
            "core_version": detected.get("core_version"),
            "core_reason": detected.get("core_reason"),
            "summary": result["summary"],
            "components": result["components"],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    html_text = report.render(detected["url"], result, detected, stats)
    with open(args.out, "w", encoding="utf-8") as handle:
        handle.write(html_text)
    print(
        f"التقرير: {args.out}  |  متأثر: {result['summary']['vulnerable']}  "
        f"مش معروف: {result['summary']['unknown']}  سليم: {result['summary']['clean']}"
    )
    return 0


def command_stats(args):
    stats = db.stats(args.db)
    if not stats.get("cves"):
        print("القاعدة فاضية أو مش موجودة.")
        return 1
    print(
        f"الثغرات: {stats['cves']}  |  نطاقات الإصدارات: {stats['ranges']}  |  "
        f"على قائمة CISA: {stats['kev']}  |  اتبنت: {stats['built_at']}  |  "
        f"قائمة CISA: {stats['kev_date']}"
    )
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="misbar", description="مِسبار — فاحص ووردبريس عربي بقاعدة ثغرات محلية"
    )
    parser.add_argument("--version", action="version", version=f"misbar {__version__}")
    subparsers = parser.add_subparsers(dest="command")

    update = subparsers.add_parser("update", help="بناء أو تحديث قاعدة الثغرات المحلية")
    update.add_argument("--db", default=None, help="مسار قاعدة البيانات")
    update.add_argument("--pages", type=int, default=15, help="أقصى عدد صفحات من NVD لكل كلمة")
    update.set_defaults(func=command_update)

    scan = subparsers.add_parser("scan", help="فحص موقع وإخراج تقرير عربي")
    scan.add_argument("url", help="عنوان الموقع، مثال: https://example.com")
    scan.add_argument("--db", default=None, help="مسار قاعدة البيانات")
    scan.add_argument("--out", default="misbar-report.html", help="ملف التقرير")
    scan.add_argument("--json", action="store_true", help="اطبع النتيجة JSON كمان")
    scan.add_argument(
        "--shallow", action="store_true", help="من غير قراءة readme.txt وstyle.css لكل مكوّن"
    )
    scan.set_defaults(func=command_scan)

    stats = subparsers.add_parser("stats", help="حالة قاعدة الثغرات")
    stats.add_argument("--db", default=None)
    stats.set_defaults(func=command_stats)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 1
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
