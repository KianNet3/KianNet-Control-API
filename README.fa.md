# KianNet Stage 5 API

سرویس سهمیه پوشه رایگان KianNet با PostgreSQL.

متغیرهای Railway:
- DATABASE_URL: اتصال PostgreSQL
- ADMIN_TOKEN: رمز محرمانه پنل، فقط در Variables سرویس API و هرگز داخل APK یا مخزن عمومی.

API:
- POST /v1/register
- GET /v1/status
- POST /v1/start
- POST /v1/heartbeat (هر ۲۰ ثانیه)
- POST /v1/stop
- GET /health
- GET /admin/devices
- POST /admin/device

هدرهای دستگاه: X-Device-Id و X-Device-Secret.

سیاست فقط برای پوشه رایگان: روزانه ۷۰ دقیقه، نوبت اول ۴۰ دقیقه و نوبت دوم ۳۰ دقیقه، بازنشانی ساعت ۰۰:۰۰ Asia/Tehran. حجم نامحدود.

شناسه باید تصادفی و مختص برنامه باشد، نه IMEI یا شماره سریال. پاک‌شدن داده برنامه یا نصب مجدد ممکن است شناسه محلی را از بین ببرد؛ برای جلوگیری مطلق از ساخت هویت جدید، ورود حساب یا Play Integrity لازم است.
