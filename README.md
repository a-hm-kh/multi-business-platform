# Multi-business platform — 0.2.0
**Development foundation only / إصدار تأسيسي للتطوير فقط.** Not an installer or usable business product. The full specification and earlier design are preserved. Start with PROJECT_STATUS.md and DECISIONS.md.

## التشغيل المحلي على Windows (بعد توفير الأدوات)
هذه تعليمات تشغيل للتحقق من الإصدار، وليست تأكيدًا بأنه اجتاز الاختبارات. لا تستخدم بيانات عملاء حقيقية.
1. فك ضغط الحزمة إلى مجلد مستقل. ثبّت Docker Desktop مع Linux containers وDocker Compose v2 (وتحقق من شروط ترخيصه). شغّل Docker Desktop.
2. افتح PowerShell داخل مجلد المشروع الذي يحتوي `compose.yaml`. شغّل:
   ```powershell
   powershell -NoProfile -File .\scripts\setup-dev.ps1
   docker compose config --quiet
   docker compose up -d --build
   ```
   إذا منع Windows تشغيل السكربت، راجع مصدره ثم نفّذه وفق سياسة الجهاز؛ لا تعطل سياسة الأمان العامة. بديلًا، إذا كان Python 3 مثبتًا: `python scripts/setup-dev.py`.
3. افتح في المتصفح `http://127.0.0.1:5080/health/live` و`http://127.0.0.1:5080/health/ready`. المتوقع بعد نجاح التهيئة: `{"status":"healthy"}`. عقد API في `http://127.0.0.1:5080/openapi/v1.json`. لا توجد واجهة مستخدم بعد.
4. لتشغيل اختبارات .NET، ثبّت .NET 10 SDK ثم شغّل:
   ```powershell
   dotnet restore Platform.slnx
   dotnet build Platform.slnx -c Release --no-restore
   dotnet test Platform.slnx -c Release --no-build --no-restore
   ```
5. في بيئة محلية تجريبية فقط، ومع Python 3، شغّل `python scripts/smoke-test.py` لاختبارات التكامل (توقف قاعدة التطوير مؤقتًا ثم تعيد تشغيلها). لا تشغله على بيانات إنتاجية.
6. للإيقاف: `docker compose down`. لا تضف `-v` إلا إذا كنت تريد حذف بيانات التطوير عمدًا. لا تحذف أو تغيّر `.env` مع إبقاء قاعدة البيانات القديمة. لا تشارك هذا الملف أو سجلات تحتوي أسرارًا.

## Linux/macOS
From the project directory: `python3 scripts/setup-dev.py`, `docker compose config --quiet`, `docker compose up -d --build`. Run .NET commands above with .NET 10 SDK and `python3 scripts/smoke-test.py`. Local-only. No production config exists.

## What the code does
- Health endpoints and generated OpenAPI contract; readiness queries the control schema with a dedicated read-only runtime identity.
- Separate bootstrap and migration roles; one local control database, not tenant operational DBs yet.
- Reference templates: restaurant, pharmacy, retail, supermarket and ecommerce. No sample customer data.
- Unit test source plus live Docker/PostgreSQL smoke harness. CI workflow is provided but has not run.

## Continuity
Original PDF is in `docs/`. REQUIREMENTS.md preserves 572 source entries, not a fully validated acceptance matrix. The ZIP is a source snapshot; the accompanying Git bundle retains the commit history (`git clone Platform_v0.2.git.bundle platform-repo` from the directory containing the bundle). Use either extracted source or cloned repository as the working directory. Keep credentials outside Git. Read PROJECT_STATUS.md before changes. No launch, hardware tests, regulatory approval or professional accounting/security reviews have been performed.

## One-command foundation verification (disposable)
On a machine with Python 3.10+, .NET 10 SDK and a running local Docker Engine/Desktop with Compose, double-click `VERIFY-FOUNDATION.cmd` on Windows or run `python3 scripts/verify-foundation.py` on Linux/macOS. Port 5080 must be free. The runner builds/tests a temporary source copy, uses a unique local Compose project and newly generated credentials, executes the existing smoke suite and removes only its disposable containers/volumes. It writes `foundation-verification.txt` next to this README. Review the report for any environment-specific sensitive information before sharing. A nonzero exit or blocked/failed gate is not approval to progress. Full runner execution is not yet verified; missing-tools detection has been exercised.
