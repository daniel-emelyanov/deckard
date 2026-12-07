# Deckard – הסבר קצר (לראיון)

## איך מריצים
```
py -3.14 -m venv .venv
.venv/Scripts/python -m pip install -r requirements-dev.txt
.venv/Scripts/python -m deckard tests/samples/phishing.eml        # CLI
.venv/Scripts/python -m deckard tests/samples/phishing.eml --json
.venv/Scripts/python -m uvicorn deckard.web:app --port 8000      # UI: http://localhost:8000
.venv/Scripts/python -m pytest -q                                # 173 בדיקות
```

## מסלול סריקה, קובץ אחרי קובץ
1. **cli.py / web.py** – מקבלים קובץ. ב-web: רק ‎.txt/.eml, עד 1MiB (נבדק גם לפי Content-Length וגם בקריאה).
2. **parser.py** – `parse_email(bytes)`:
   - מחליט אם זו הודעה עם headers (שורה ראשונה היא header ויש header מוכר) או טקסט חופשי.
   - טקסט חופשי: sender/headers/authentication = None + סיבה ב-`unavailable`.
   - הודעה: כל חלק (headers, sender, authentication, content, attachments) נשלף ב-try נפרד. כשל = None + `"extraction failed: <סוג החריגה>"`.
   - Authentication: רק ה-`Authentication-Results` העליון, ורק אם ה-authserv-id ברשימת המהימנים.
   - קבצים מצורפים: רק metadata (שם, סיומת, content-type). הבתים לא נקראים.
3. **links.py** – HTML לטקסט ואיסוף `<a href>` עם טקסט התצוגה, ו-URL מטקסט. אין fetch.
4. **brands.py** – Public Suffix List (מותקן מקומית), edit distance, נרמול leet/homoglyph.
5. **analyzers/*.py** – שישה מודולים, כל אחד `RULES` = רשימת `Rule` עם פונקציה קצרה אחת לכל חוק.
6. **engine.py** – לולאה אחת: מריצה כל חוק, חריגה הופכת ל-ERROR (רק סוג החריגה נשמר), מחשבת סטטוס analyzer, מסכמת.
7. **scoring.py** – סכום משקלים של חוקים ייחודיים ב-MATCHED, ספים 10/25/45, URL-001 עוקף ל-CRITICAL. בודק את המדיניות כבר ב-import (‏48 מזהים, סכומים 25/23/20/17/9/6).
8. **history.py** – שורת סיכום לכל סריקה ב-SQLite. אף פעם לא גוף המייל.
9. תוצאה: טקסט ב-CLI, JSON ב-API, HTML עם escaping מלא ב-UI.

## החלטות מרכזיות (פירוט ב-docs/DECISIONS.md)
- **אין מחלקות/plugins**: מודול = רשימת חוקים. קל לקרוא ולבדוק.
- **משקלים מופרדים מהחוקים**: המדיניות נבדקת בנפרד ונכשלת מוקדם.
- **None / "" / []**: "חסר", "קיים וריק", "נבדק ולא נמצא". חוק על נתון חסר מחזיר UNDETERMINED ולא MATCHED: לא ממציאים ממצא מחוסר מידע.
- **Data sufficiency** לא משנה את ההחלטה, רק מזהיר. טקסט חופשי לא יכול להגיע לציון גבוה, ולכן ה-UI מזהיר ש"ציון נמוך" אינו "בטוח".
- **אמון ב-Authentication-Results**: השרת המקבל מוסיף header למעלה; מה שמתחתיו יכול להיות מזויף על ידי השולח.
- **/health לא בודק DB**: אחרת נפילת DB מוציאה את כל המכונות מה-ALB בבת אחת.
- **URL-001**: רק רשומות סינתטיות. לא המצאתי מודיעין איומים.

## מגבלות
- רשימת מותגים קטנה (12), ביטויים באנגלית בלבד.
- Authentication רק מ-mx.google.com כברירת מחדל; ייצוא מספק אחר ייתן UNDETERMINED.
- אין DNS, מוניטין או sandbox. זה בכוונה (קלט עוין, דטרמיניזם).
- RDS/PostgreSQL, Terraform וניטור עדיין לא נכתבו (שלבים 5-6).

## שאלות צפויות בראיון ותשובות
- **למה חוקים ולא ML?** דטרמיניסטי, ניתן להסבר לכל ממצא, אין צורך בנתוני אימון. החיסרון: כיסוי מוגבל ותחזוקה ידנית.
- **מה קורה אם חוק קורס?** הוא ERROR, השאר רצים, ה-analyzer הוא PARTIAL וה-data sufficiency הוא LIMITED. בדוח רק סוג החריגה, כדי שתוכן מייל לא ידלוף.
- **למה לא "שתי התוויות האחרונות" לדומיין?** ‏`example.co.uk` היה הופך ל-`co.uk`. לכן PSL.
- **איך מזהים typosquatting?** OSA edit distance על התווית בלי הסיומת, סף 1 (או 2 לתוויות של 8+ תווים), ומדלגים על תוויות קצרות מ-5.
- **איך מונעים XSS מתוכן המייל?** Jinja autoescape, CSP ‏`default-src 'none'`, קישורים מהמייל מוצגים כטקסט בלבד.
- **מה עם קבצים גדולים / zip bomb?** תקרת 1MiB. מצורפים לא נפתחים ולא מפוענחים בכלל.
- **למה severity וגם weight?** severity מיועד לתצוגה, weight להחלטה. הם מופרדים בכוונה.
- **איך זה יעבוד על AWS?** שתי מכונות EC2 בשני AZ מאחורי ALB עם health check על `/health`, ו-RDS להיסטוריה (שלב 5, עוד לא בוצע).
- **מה היית משפר?** feed אמיתי ל-URL-001, עוד מותגים ושפות, כיול משקלים על דאטה מתויג, Postgres, Gmail add-on.

## ממשק המשתמש (עיצוב מחדש)
- תבניות Jinja בצד השרת, קובץ CSS אחד, קובץ JS קטן אחד (`static/app.js`). אין framework ואין build.
- ה-CSP נשאר קשוח: נוספו רק `img-src 'self'` (הלוגו) ו-`script-src 'self'` (app.js). אין `unsafe-inline`, לכן גם `style=` חסום. לכן מד הציון הוא SVG עם `stroke-dasharray` כ-attribute ולא כ-style.
- `analyzer_view()` ב-web.py: אנלייזר שלא היה לו מידע ("No data") או שלא היה לו מה לבדוק ("Nothing to check") לא מוצג כ"נקי".
- Insufficient data מוצג באפור ובכותרת "Insufficient data", עם ה-verdict האמיתי של המנוע לצידו.
- לכל צבע יש גם טקסט. ראיות (evidence) מוצגות כטקסט escaped בלבד, קישורים לא לחיצים.

**שאלה צפויה:** למה לא React? – שלושה מסכים, בלי state מורכב. רינדור בצד השרת + CSP קשוח = פחות קוד ופחות משטח תקיפה.
**שאלה צפויה:** איך מוודאים שאין XSS בממשק החדש? – autoescape של Jinja, `textContent` בלבד ב-JS, CSP בלי inline, ובדיקות ב-`tests/test_web.py`.

## תוסף Gmail (בונוס)
- **מסלול:** פתיחת מייל מציגה כרטיס עם כפתור "Scan with Deckard" והסבר. לא נקרא שום תוכן ולא נשלחת בקשה. בלחיצה: `setCurrentMessageAccessToken(e.gmail.accessToken)`, אחר כך `getMessageById(e.gmail.messageId).getRawContent()`, ואחר כך `POST /api/gmail/scan` עם `message/rfc822` ומפתח התוסף (Bearer). השרת מריץ את אותו pipeline כמו העלאת קובץ. הכרטיס מציג verdict, ציון ועד 3 ממצאים, ו-"See Full Analysis" פותח את `/report/<scan_id>`.
- **קבצים:** `gmail-addon/*.js` (לקוח דק), `deckard/gmail.py` (מצבי קלט, סיכום לכרטיס), `deckard/auth.py` (בעלים), `deckard/web.py` (נתיבים חדשים), `deckard/history.py` (owner, דוחות שמורים).
- **Scopes:** `gmail.addons.execute`, `gmail.addons.current.message.action`, `script.external_request`. בלי גישה לכל התיבה, בלי thread ובלי כתיבה.
- **שאלה פתוחה:** התיעוד של Google לא מבטיח ש-`getRawContent()` עובד עם action scope. אם הוא נכשל, נשלחים רק From, Reply-To, Subject והגוף. השרת מסמן headers, authentication ו-attachments כ-unavailable, החוקים שלהם יוצאים UNDETERMINED, והכרטיס והדוח מציגים "Limited coverage". עוד לא נבדק בהתקנה חיה.
- **בעלות:** לא היו משתמשים. הוספתי בעלים יחיד עם שני סודות: `DECKARD_OWNER_KEY` להתחברות בדפדפן (cookie חתום ב-HMAC) ו-`DECKARD_ADDON_KEY` לתוסף. סוד חסר פירושו שהשירות סגור. העלאות אנונימיות עובדות כמו קודם, אבל לא רואות סריקות של הבעלים.
- **אבטחה:** הטוקן של Gmail לא יוצא מ-Apps Script. אין redirects. מגבלת 1MiB בצד הלקוח ובצד השרת, כולל ספירה בזמן קריאה. escape לכל טקסט בכרטיס. בלוגים רק מזהה סריקה, תוצאה ומשך.

**שאלה צפויה:** מה מונע ממי שיודע scan id לראות דוח? – הדוח נשמר רק לסריקות של בעלים, והגישה דורשת session של אותו בעלים. מזהה לא קיים ומזהה של מישהו אחר מקבלים 404 זהה.
**שאלה צפויה:** למה לא לבקש `mail.google.com` ולקבל MIME מלא בוודאות? – זו גישה לכל התיבה, כולל מחיקה. העיקרון הוא least privilege. עדיף כיסוי מוגבל ומסומן בכנות.
**שאלה צפויה:** למה שני מפתחות? – מפתח תוסף שדלף לא פותח את ממשק הווב, ולהפך.

## ענן (AWS) – Terraform (נפרס ב-2026-12-07, בדיקות בסיס עברו)

- **מסלול:** CloudFront (HTTPS) ← ALB (רק מרשימת ה-prefix של CloudFront + header סודי, אחרת 403) ← שני EC2 ב-2 AZ (Docker, image מ-ECR) ← RDS PostgreSQL 16 פרטי (TLS verify-full) ו-Valkey Serverless פרטי (TLS + משתמש RBAC).
- **history.py:** אם `DECKARD_DB_HOST` מוגדר – PostgreSQL, אחרת SQLite כמו קודם. אותו SQL, pool קטן, אתחול סכמה חוזר עם advisory lock כדי ששני השרתים לא יתנגשו.
- **cache.py:** מפתח = טביעת קונפיגורציה (גרסאות + תוכן קבצי החוקים) + מצב קלט + SHA-256 של הקלט. נשמר רק הדוח בלי metadata (בלי בעלים, שם קובץ, היסטוריה). כל hit מקבל UUID וזמן חדשים ושורה חדשה ב-RDS. תקלה ב-cache ← `cache_error` וסריקה רגילה (בלי retries, השהיה של 30 שניות). לא שומרים תוצאה עם ERROR או תוצאה תלוית-זמן (HDR-006 בלי Received).
- **logs.py:** JSON לשורה, רק שדות מרשימה מותרת, חריגות לפי סוג בלבד, בלי access log.
- **סודות:** סיסמאות ומפתחות נוצרים כ-ephemeral ונכתבים ב-write-only – לא נשמרים ב-state. רק ה-header של CloudFront נמצא ב-state. סיסמת admin של RDS מנוהלת ע"י RDS, וה-EC2 לא יכול לקרוא אותה. משתמש האפליקציה נוצר ע"י `deploy/db_init.py` דרך port forward של SSM.
- **סדר פריסה:** ECR ← push של image ← apply מלא ← db_init. עד ש-db_init רץ הקונטיינר נופל ו-Docker מפעיל אותו מחדש, כך שה-ALB לא שולח אליו תנועה.

**שאלות צפויות:**
- *למה /health לא בודק DB?* כי נפילת DB הייתה מוציאה את שני השרתים מה-ALB בבת אחת. במקום זה, השרת לא עולה בלי DB, ובקשה שנכשלת מקבלת 503.
- *האם ה-cache מדליף בין משתמשים?* מה שנשמר תלוי רק בבייטים של הקלט, ומי שמקבל hit כבר מחזיק את אותו מייל. סיכון שנשאר: לפי זמן התגובה אפשר לנחש שמישהו סרק את אותו מייל בשעה האחרונה.
- *למה ה-alarm של Unhealthy Target הוא ביטוי?* מכונה שנעצרה מקבלת ב-ALB מצב `unused` ולא `unhealthy`, אז הביטוי הוא `max(unhealthy, 2 - healthy)`.
- *מה עוד לא נבדק?* failover, cache ב-AWS (hit, נפילה, ביצועים), זרימת הבעלים, Gmail חי, destroy.
