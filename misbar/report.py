"""تقرير عربي واحد، HTML مكتفي بذاته من غير أي مكتبة خارجية أو ملف بعيد."""

from __future__ import annotations

import html
from datetime import datetime

STATUS_AR = {
    "vulnerable": "متأثر",
    "unknown": "مش معروف",
    "clean": "سليم",
}
STATUS_CLASS = {"vulnerable": "bad", "unknown": "warn", "clean": "ok"}
TYPE_AR = {"plugin": "إضافة", "theme": "قالب"}


def _esc(value):
    return html.escape("" if value is None else str(value), quote=True)


def _status(value):
    return STATUS_AR.get(value, "مش معروف")


def _meaning(component, finding):
    label = TYPE_AR.get(component["type"], "مكوّن")
    if finding["status"] == "vulnerable":
        return (
            f"الإصدار {finding['version']} من {label} «{component['slug']}» داخل النطاق اللي "
            f"NVD بتقول إنه متأثر بالثغرة {finding['cve']}."
        )
    if finding["status"] == "clean":
        return (
            f"الإصدار {finding['version']} من {label} «{component['slug']}» بره النطاق المتأثر "
            f"بالثغرة {finding['cve']}، يعني الثغرة دي مش منطبقة عليه."
        )
    return f"مش قادرين نحكم على {label} «{component['slug']}» بالنسبة للثغرة {finding['cve']}: {finding['reason']}."


def _risk(finding):
    if finding["kev"]:
        return "الثغرة دي في قائمة CISA للثغرات المستغلة فعليًا، يعني فيه استغلال حقيقي مش نظري."
    severity = finding.get("severity_ar") or "مش معروفة"
    score = finding.get("cvss")
    if score:
        return f"درجة الخطورة {severity} بدرجة {score} من ١٠ حسب NVD."
    return f"درجة الخطورة {severity}، ومفيش درجة CVSS مسجلة في NVD."


def _fix(component, finding):
    label = TYPE_AR.get(component["type"], "المكوّن")
    if finding["status"] == "clean":
        return "مفيش إصلاح مطلوب للمكوّن ده من ناحية الثغرة دي. خلّي التحديث التلقائي شغال."
    return (
        f"حدّث {label} «{component['slug']}» لآخر إصدار من مستودع ووردبريس الرسمي، "
        f"وشوف تفاصيل الإصلاح في {finding['url'] or 'NVD'}."
    )


def _verify(component):
    return (
        f"شغّل الأداة تاني على نفس الموقع بعد التحديث. لو إصدار «{component['slug']}» "
        f"بقى بره النطاق، الحالة هتتحول لسليم. ولو الإصدار لسه مش مقروء، الحالة هتفضل "
        f"«مش معروف» وده مقصود."
    )


def render(target, result, detected, stats, generated_at=None):
    generated_at = generated_at or datetime.now().strftime("%Y-%m-%d %H:%M")
    summary = result["summary"]
    parts = []
    parts.append(
        f"""<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>تقرير مِسبار — {_esc(target)}</title>
<style>
:root {{ --ink:#16181d; --muted:#5a616a; --line:#d8dde3; --bad:#b42318; --warn:#b54708; --ok:#067647; --bg:#f7f8fa; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--ink); font-family:"Segoe UI","Noto Naskh Arabic",Tahoma,Arial,sans-serif; line-height:1.7; }}
main {{ max-width:980px; margin:0 auto; padding:28px 20px 60px; }}
h1 {{ font-size:26px; margin:0 0 4px; }}
h2 {{ font-size:19px; margin:28px 0 10px; border-bottom:1px solid var(--line); padding-bottom:6px; }}
.meta {{ color:var(--muted); font-size:14px; }}
.cards {{ display:flex; gap:12px; flex-wrap:wrap; margin:18px 0 6px; }}
.card {{ background:#fff; border:1px solid var(--line); border-radius:10px; padding:12px 16px; min-width:150px; }}
.card b {{ display:block; font-size:24px; }}
.bad b {{ color:var(--bad); }} .warn b {{ color:var(--warn); }} .ok b {{ color:var(--ok); }}
table {{ width:100%; border-collapse:collapse; background:#fff; border:1px solid var(--line); border-radius:10px; overflow:hidden; }}
th, td {{ text-align:right; padding:9px 12px; border-bottom:1px solid var(--line); font-size:14px; vertical-align:top; }}
th {{ background:#eef1f5; font-weight:600; }}
tr:last-child td {{ border-bottom:0; }}
.pill {{ display:inline-block; padding:1px 9px; border-radius:999px; font-size:12px; font-weight:600; }}
.pill.bad {{ background:#fde3e1; color:var(--bad); }}
.pill.warn {{ background:#fdefd7; color:var(--warn); }}
.pill.ok {{ background:#e2f5ec; color:var(--ok); }}
.item {{ background:#fff; border:1px solid var(--line); border-radius:10px; padding:14px 16px; margin:12px 0; }}
.item h3 {{ margin:0 0 6px; font-size:16px; }}
.kv {{ margin:4px 0; font-size:14px; }}
.kv span {{ color:var(--muted); }}
.en {{ direction:ltr; text-align:left; background:#f3f5f8; border-radius:8px; padding:8px 10px; font-size:13px; color:#333a42; }}
.note {{ background:#fff; border:1px solid var(--line); border-right:4px solid var(--muted); border-radius:8px; padding:12px 14px; font-size:14px; }}
footer {{ margin-top:30px; color:var(--muted); font-size:13px; }}
</style>
</head>
<body><main>
<h1>تقرير مِسبار</h1>
<p class="meta">الموقع: <bdi>{_esc(target)}</bdi> &nbsp;·&nbsp; وقت التقرير: <bdi>{_esc(generated_at)}</bdi> &nbsp;·&nbsp; قاعدة الثغرات: {_esc(stats.get('cves') or 0)} ثغرة، اتبنت <bdi>{_esc((stats.get('built_at') or '')[:10] or 'مش مسجّل')}</bdi> &nbsp;·&nbsp; قائمة CISA: <bdi>{_esc((stats.get('kev_date') or '')[:10] or 'مش مسجّلة')}</bdi></p>

<div class="cards">
  <div class="card bad"><b>{summary['vulnerable']}</b>مكوّن متأثر</div>
  <div class="card warn"><b>{summary['unknown']}</b>مكوّن مش معروف</div>
  <div class="card ok"><b>{summary['clean']}</b>مكوّن سليم</div>
  <div class="card"><b>{summary['kev']}</b>ثغرة مستغلة فعليًا</div>
</div>
"""
    )
    if not detected.get("ok"):
        parts.append(f'<div class="note">مقدرناش نقرا الموقع: {_esc(detected.get("reason"))}</div>')
    parts.append("<h2>النواة</h2>")
    if detected.get("core_version"):
        parts.append(
            f'<p class="kv">إصدار ووردبريس: <b>{_esc(detected["core_version"])}</b> '
            f'<span>(مقروء من وسم generator في الصفحة)</span></p>'
        )
    else:
        parts.append(
            f'<div class="note">إصدار النواة مش معروف. السبب: {_esc(detected.get("core_reason") or "مفيش سبب مسجّل")}</div>'
        )
    parts.append("<h2>المكوّنات</h2>")
    if not result["components"]:
        parts.append('<div class="note">مفيش إضافات أو قوالب ظاهرة في الصفحة الرئيسية. ده مش معناه إن مفيش، بس معناه إننا مش شايفينها من برّه.</div>')
    else:
        parts.append("<table><tr><th>المكوّن</th><th>النوع</th><th>الإصدار</th><th>الحالة</th><th>السبب</th></tr>")
        for component in result["components"]:
            version = component["version"] or "مش مقروء"
            reason = component["version_reason"] or ""
            if component["status"] == "vulnerable":
                reason = "فيه ثغرة واحدة على الأقل منطبقة على الإصدار ده"
            elif component["status"] == "unknown" and not reason:
                reason = "مفيش بيانات كافية للحكم"
            parts.append(
                f'<tr><td>{_esc(component["slug"])}</td>'
                f'<td>{_esc(TYPE_AR.get(component["type"], component["type"]))}</td>'
                f'<td>{_esc(version)}</td>'
                f'<td><span class="pill {STATUS_CLASS.get(component["status"], "warn")}">{_status(component["status"])}</span></td>'
                f"<td>{_esc(reason)}</td></tr>"
            )
        parts.append("</table>")
    details = [c for c in result["components"] if c["findings"]]
    if details:
        parts.append("<h2>التفاصيل</h2>")
        for component in details:
            interesting = [f for f in component["findings"] if f["status"] != "clean"]
            clean = [f for f in component["findings"] if f["status"] == "clean"]
            interesting.sort(key=lambda f: (f["status"] != "vulnerable", -(f["cvss"] or 0)))
            if clean:
                ids = "، ".join(f["cve"] for f in clean if f["cve"])
                parts.append(
                    f'<div class="note">في {len(clean)} ثغرة تاريخية لنفس المكوّن '
                    f'«{_esc(component["slug"])}» مش منطبقة على الإصدار {_esc(component["version"] or "ده")}'
                    + (f' (<span dir="ltr">{_esc(ids)}</span>)' if ids else "")
                    + "، فمش معروضة بالتفصيل.</div>"
                )
            for finding in interesting:
                title = finding["cve"] or f'{TYPE_AR.get(component["type"], "مكوّن")} {component["slug"]}'
                badge = STATUS_CLASS.get(finding["status"], "warn")
                kev = ' · <b style="color:#b42318">مستغلة فعليًا (CISA KEV)</b>' if finding["kev"] else ""
                parts.append(
                    f'<div class="item"><h3>{_esc(title)} '
                    f'<span class="pill {badge}">{_status(finding["status"])}</span>{kev}</h3>'
                    f'<p class="kv"><span>المعنى:</span> {_esc(_meaning(component, finding))}</p>'
                    f'<p class="kv"><span>الخطر:</span> {_esc(_risk(finding))}</p>'
                    f'<p class="kv"><span>الإصلاح:</span> {_esc(_fix(component, finding))}</p>'
                    f'<p class="kv"><span>التحقق:</span> {_esc(_verify(component))}</p>'
                    + (f'<p class="en">{_esc(finding["summary_en"])}</p>' if finding["summary_en"] else "")
                    + "</div>"
                )
    parts.append(
        """<h2>الأداة دي مش بتقيس إيه</h2>
<div class="note">
<p>مِسبار بيقرا من برّه زي أي زائر: الصفحة الرئيسية، وملفات readme.txt وstyle.css. عشان كده:</p>
<ul>
<li>أي إضافة أو قالب مش ظاهر في الصفحة الرئيسية مش هيتشاف، حتى لو مثبّت.</li>
<li>الإصدار اللي مش مكتوب في ملف عام هيفضل «مش معروف» وده مقصود، مش خطأ.</li>
<li>مفيش أي محاولة دخول، ولا تخمين كلمات مرور، ولا استغلال لأي ثغرة.</li>
<li>الثغرة اللي NVD بتذكرها بكلام بس من غير نطاق إصدار مقروء بتظهر «مش معروف» ومش «متأثر».</li>
</ul>
</div>
<footer>مِسبار — أداة مفتوحة المصدر، MIT. بيانات الثغرات من NVD وCISA KEV. التقرير ده قراءة فقط، ومفيش فيه أي تعديل على الموقع.</footer>
</main></body></html>"""
    )
    return "\n".join(parts)
