---
lang: ar
title: طرق التركيب
permalink: /ar/setups.html
nav_exclude: true
---

# طرق التركيب

[English](../setups.html)

Sentinel وكيل عكسي (reverse proxy): تسير الطلبات هكذا **الزائر ← (الوكيل أو شبكة CDN لديك) ← Sentinel ← تطبيقك**. تشرح هذه الصفحة المواضع المعتادة التي يعمل فيها، وكيف تتأكد من أنه يعمل. الإعدادات مكتوبة كمفاتيح في `sentinel.yaml`، ولكل منها متغير بيئة ([الإعدادات](configuration.html)).

## هل يعمل؟

شغّل الأوامر التالية على العنوان الذي يستخدمه الزوار (استبدل `https://shop.example.com`):

```bash
# 1. Sentinel answers
curl -s https://shop.example.com/__sentinel/health
# {"status":"ok","mode":"monitor",...}

# 2. It sees attacks: in monitor mode this still reaches your app,
#    and the dashboard's console shows it as DETECTED (WOULD BLOCK)
curl -s -o /dev/null -w "%{http_code}\n" "https://shop.example.com/?q=1'+UNION+SELECT+password+FROM+users--"

# 3. It sees the real visitor's IP: open the dashboard's console and check
#    the IP of your own request is your public IP, not your proxy's.
```

إذا أظهرت الخطوة 3 عنوان الوكيل أو موزّع الحمل لديك، فاضبط `trusted_proxies` كما هو موضح أدناه. من دونه يظهر كل الزوار بعنوان IP واحد: فحظر مهاجم واحد يحظر الجميع، وتُحسب حدود الطلبات للجميع معًا.

## خلف Nginx (أو Apache أو Caddy أو Traefik)

اترك لـ Nginx العمل الذي يؤديه أصلًا (الشهادات والملفات الثابتة)، ومرّر الباقي عبر Sentinel:

```nginx
location / {
    proxy_pass         http://127.0.0.1:8080;
    proxy_set_header   Host              $host;
    proxy_set_header   X-Forwarded-For   $proxy_add_x_forwarded_for;
    proxy_set_header   X-Forwarded-Proto $scheme;
    # WebSockets
    proxy_http_version 1.1;
    proxy_set_header   Upgrade    $http_upgrade;
    proxy_set_header   Connection $connection_upgrade;
}
```

(يتطلب `$connection_upgrade` التعريف المعتاد `map $http_upgrade $connection_upgrade { default upgrade; '' close; }` في كتلة `http`.)

```yaml
listen: "127.0.0.1:8080"          # only Nginx can reach Sentinel
upstream: http://127.0.0.1:3000   # your app
trusted_proxies: [127.0.0.1/32]   # believe X-Forwarded-For from Nginx only
```

أبقِ `Host` كما هو: يختار Sentinel الموقع حسب اسم المضيف، ويمرّره إلى تطبيقك دون تغيير.

## خلف Cloudflare

يرسل Cloudflare عنوان الزائر في `X-Forwarded-For`. لا تثق به إلا إذا جاء من عناوين Cloudflare نفسها ([القائمة الحالية](https://www.cloudflare.com/ips/))؛ وكلمة `cloudflare` تعني هذه العناوين:

```yaml
trusted_proxies: [cloudflare]   # all of Cloudflare's ranges, built in
```

تضيف خطة Cloudflare المجانية أمام Sentinel ما لا يستطيع خادم واحد فعله وحده: امتصاص هجمات الإغراق (DDoS)، وشبكة CDN توصل موقعك من مكان قريب من كل زائر. ويتولى Sentinel خلفها العمل الدقيق: حجب مشروح، وتسجيل الدخول، وحدود لكل مستخدم.

- **HTTPS:** اضبط وضع SSL في Cloudflare على *Full (strict)* وأعطِ Sentinel [شهادة origin من Cloudflare](https://developers.cloudflare.com/ssl/origin-configuration/origin-ca/) (`tls.cert_file`، `tls.key_file`، `tls.listen: ":443"`). يعمل HTTPS التلقائي في Sentinel خلف Cloudflare أيضًا، لكن شهادة origin أبسط.
- **Cloudflare Tunnel** (`cloudflared`): وجّه النفق إلى `http://localhost:8080` واضبط `trusted_proxies: [127.0.0.1/32]`.
- أغلق جدار حماية الخادم إلا أمام عناوين Cloudflare، حتى لا يلتفّ أحد حول Cloudflare ويضلّل Sentinel بشأن هوية المتصل.

## على Kubernetes

يشغّل الـ chart برنامج Sentinel كـ Deployment وService. وجّه الـ Ingress لديك إلى Sentinel بدلًا من تطبيقك:

```bash
helm install sentinel ./deploy/helm/sentinel --set config.upstream=http://my-app:3000
```

```yaml
# your Ingress: send traffic to Sentinel, not to the app
spec:
  rules:
    - host: shop.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: sentinel
                port: { number: 80 }   # the chart's Service port
```

- يثق الـ chart بـ `X-Forwarded-For` القادم من النطاقات الخاصة للعنقود (`trusted_proxies`)، ومنها يرسل الـ Ingress controller.
- إذا كان لديك نسختان أو أكثر، فلا يُتشارك الحظر وحدود الطلبات إلا عبر Redis: اضبط `REDIS_URL` (قيمة `env` في الـ chart). للحسابات والمفتاح السري: `DATABASE_URL` و`secret.create: true`.
- عدة تطبيقات: يحميها Sentinel واحد كلها عبر `sites` ([عدة مواقع](configuration.html#several-sites))، مع قاعدة Ingress لكل تطبيق.

### Sentinel نفسه كـ Ingress controller

بدلًا من وضع Sentinel خلف ingress controller آخر، يمكنه أن يكون هو الـ ingress controller: يقرأ كل Ingress يحمل `ingressClassName: sentinel` ويحمي مضيفيه ويوجّههم بنفسه.

```bash
helm install sentinel ./deploy/helm/sentinel \
  --set ingressController.enabled=true --set service.type=LoadBalancer
```

```yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  annotations:
    sentinel.io/mode: protect        # optional; default: the global mode
spec:
  ingressClassName: sentinel
  rules:
    - host: shop.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend: { service: { name: shop, port: { number: 3000 } } }
          - path: /api/
            pathType: Prefix
            backend: { service: { name: shop-api, port: { name: http } } }
```

- يصبح كل مضيف موقعًا باسم `k8s-<namespace>-<ingress>`، ويظهر في لوحة التحكم مثل أي موقع. تُطبَّق تغييرات الـ Ingress خلال 10 ثوانٍ دون إعادة تشغيل.
- المسارات بادئات (يُعامَل `Exact` كبادئة). يُتجاهَل المضيف المستخدم في Ingress آخر أو في ملف الإعدادات، مع تحذير في السجل.
- HTTPS: أنهِه عند موزّع الحمل السحابي، أو استخدم `tls.auto_domains` (لا تُقرأ أسرار `tls:` الخاصة بالـ Ingress).
- يمنح الـ chart صلاحية القراءة فقط: عرض الـ Ingresses وجلب الـ Services.
- الإعداد: `kubernetes_ingress_class` / `KUBERNETES_INGRESS_CLASS`.

## مباشرةً على الإنترنت

لا يوجد وكيل أمامه: يستخدم Sentinel المنفذين 80 و443 بنفسه ويحصل على شهادات من Let's Encrypt.

```yaml
listen: ":80"
tls:
  auto_domains: [shop.example.com]   # or [sites] for every site's host names
  auto_email: you@example.com
upstream: http://127.0.0.1:3000
```

هنا لا تضبط `trusted_proxies`: يتصل الزوار بـ Sentinel مباشرةً.
