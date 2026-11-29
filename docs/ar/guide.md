---
lang: ar
title: دليل Sentinel
permalink: /ar/guide.html
nav_exclude: true
---

# دليل Sentinel
{: .no_toc }

[English](../guide.html)

Sentinel بوابة حماية لتطبيقات الويب وواجهات API وخدمات الذكاء الاصطناعي. يعمل أمام تطبيقك، ويفحص كل طلب (بقواعده الخاصة، وقواعد OWASP Core Rule Set، ونموذج تعلّم آلي، إلى جانب حدود الطلبات والفخاخ والحماية من حقن الأوامر)، ويشرح سبب كل قرار. يبدأ في وضع المراقبة، فترى ما سيحجبه قبل أن يحجب أي شيء.

![لوحة التحكم](../dashboard.png)

## جرّبه

على جهازك (Docker)، وتطبيقك على المنفذ 3000:

```bash
docker run --rm -it -p 8080:8080 -v sentinel-data:/var/lib/sentinel \
  -e UPSTREAM_URL=http://host.docker.internal:3000 \
  --add-host=host.docker.internal:host-gateway \
  ghcr.io/thefirstterminal/sentinel
```

ثم افتح رابط `FIRST RUN` الذي يطبعه، وأنشئ حساب المدير. على خادم Linux:

```bash
curl -fsSL https://raw.githubusercontent.com/TheFirstTerminal/sentinel/main/deploy/install.sh | sudo sh
```

أو نزّل الملف المناسب لنظامك من [صفحة التنزيل](download.html). ويمكنك تجربة محرّك الكشف دون تثبيت في [صفحة التجربة](demo.html).

## الصفحات

| الصفحة | لمن | المحتوى |
|---|---|---|
| [طرق التركيب](setups.html) | من يركّب Sentinel | خلف Nginx، أو خلف Cloudflare، أو على Kubernetes، أو مباشرةً على الإنترنت؛ وكيف تتأكد أنه يعمل |
| [الإعدادات](configuration.html) | من يشغّل Sentinel | كل الإعدادات |
| [المجاني وPro](pro.html) | الجميع | الفرق بين النسختين، والسعر، وطريقة الشراء |
| [الاختبارات](../benchmarks.html) (بالإنجليزية) | الجميع | نسبة الكشف، والاختبار المختوم، والسرعة |
| [تقرير التعلّم الآلي](../ml-report.html) (بالإنجليزية) | الجميع | مدى دقة النموذج، وأمثلة على شروحه |
| [التقييم](../evaluation.html) (بالإنجليزية) | الجميع | مهاجمة المختبر من الخارج والنتائج |
| [OWASP ASVS](../asvs.html) (بالإنجليزية) | الجميع | Sentinel مقابل معيار ASVS 4.0.3، مع النواقص |
| [سلسلة التوريد](../supply-chain.html) (بالإنجليزية) | من ينزّل أو ينشر | SBOM، وفحص الثغرات، والتواقيع، وكيف تتحقق من الملف |

## التحديث

- **Docker:** `docker pull ghcr.io/thefirstterminal/sentinel` ثم شغّل الحاوية من جديد. حسابك والاستثناءات والسجل كلها في `sentinel-data`.
- **سكربت Linux:** شغّل الأمر نفسه مرة أخرى.
- **حزمة Debian/Ubuntu أو Fedora/RHEL:** ثبّت الحزمة الجديدة فوق القديمة.
- **Homebrew:** `brew upgrade sentinel`.
- **Pro:** نزّل الإصدار الجديد من [صفحة التنزيل](download.html#pro) بمفتاح ترخيصك.

ما الذي تغيّر: [CHANGELOG](https://github.com/TheFirstTerminal/sentinel/blob/main/CHANGELOG.md). الأسئلة والمشكلات: [GitHub issues](https://github.com/TheFirstTerminal/sentinel/issues). المشكلات الأمنية: راجع [SECURITY.md](https://github.com/TheFirstTerminal/sentinel/blob/main/SECURITY.md)، وليس issue عامًا.
