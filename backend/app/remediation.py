"""База рекомендаций по устранению находок. Только защитные меры."""
from __future__ import annotations

import json
import re
import shlex
from urllib.parse import urlsplit, urlunsplit

OWASP_HEADERS = ("OWASP: HTTP Security Response Headers", "https://owasp.org/www-project-secure-headers/")
OWASP = "https://cheatsheetseries.owasp.org/cheatsheets/"
MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/"

KB: dict[str, dict] = {}


def link(label: str, url: str) -> dict:
    return {"label": label, "url": url}


def add(key, title, why, steps, snippets=None, verify="curl -sS -D - -o /dev/null {url}",
        links=None, *, category="configuration", patterns=(), templates=(), types=(),
        tools=(), telegram=True):
    KB[key] = {
        "id": key, "title": title, "category": category, "why": why,
        "steps": list(steps), "snippets": snippets or {}, "verify": verify,
        "links": links or [link(*OWASP_HEADERS)], "generic": False,
        "_patterns": list(patterns), "_templates": list(templates),
        "_types": list(types), "_tools": list(tools),
    }


def header(key, title, name, value, why, extra_steps, patterns, templates, types=(), mdn=None, category="headers"):
    js_value = json.dumps(value, ensure_ascii=False)
    snippets = {
        "nginx": f'add_header {name} "{value}" always;',
        "apache": f'Header always set {name} "{value}"',
        "caddy": f'header {name} "{value}"',
        "cloudflare": (
            "Rules → Overview → Create rule → Response Header Transform Rule\n"
            "When: all incoming requests\n"
            f"Then: Set static — {name} = {value}"
        ),
        "express": (
            "app.use((req, res, next) => {\n"
            f"  res.setHeader('{name}', {js_value});\n"
            "  next();\n"
            "});"
        ),
        "fastapi": (
            "@app.middleware('http')\n"
            "async def security_header(request, call_next):\n"
            "    response = await call_next(request)\n"
            f"    response.headers['{name}'] = {js_value}\n"
            "    return response"
        ),
        "django": (
            "class SecurityHeaderMiddleware:\n"
            "    def __init__(self, get_response):\n"
            "        self.get_response = get_response\n\n"
            "    def __call__(self, request):\n"
            "        response = self.get_response(request)\n"
            f"        response['{name}'] = {js_value}\n"
            "        return response\n\n"
            "# settings.py: добавьте класс в список MIDDLEWARE"
        ),
    }
    add(
        key, title, why,
        [f"Добавьте заголовок {name} на веб-сервере или в приложении, выбрав только одно место.",
         *extra_steps,
         "Проверьте конфигурацию сервера, примените изменения и повторите проверку."],
        snippets,
        "curl -sS -D - -o /dev/null {url}",
        [link("MDN: " + name, MDN + (mdn or name)), link(*OWASP_HEADERS)],
        category=category, patterns=patterns, templates=templates, types=types,
    )


header(
 "hsts", "Включить HSTS", "Strict-Transport-Security", "max-age=31536000; includeSubDomains",
 "HSTS заставляет браузер использовать только HTTPS и защищает от подмены соединения.",
 ["Сначала убедитесь, что HTTPS работает на основном домене и на всех поддоменах. Иначе уберите includeSubDomains.",
  "Отдавайте этот заголовок только по HTTPS; начните с небольшого max-age, если переходите постепенно."],
 [r"\bhsts\b", r"strict.transport.security"], ["http-missing-security-header-hsts", "missing-hsts"], ["hsts"])
header(
 "csp", "Настроить Content-Security-Policy", "Content-Security-Policy",
 "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
 "CSP ограничивает источники скриптов и других ресурсов, снижая риск выполнения чужого кода.",
 ["Сначала включите такую же политику в режиме Content-Security-Policy-Report-Only.",
  "Добавьте только необходимые доверенные источники для своих скриптов, стилей и API, затем включите обычную политику."],
 [r"content.security.policy", r"\bcsp\b"], ["missing-csp"], ["csp"])
header(
 "xfo", "Запретить встраивание сайта", "X-Frame-Options", "DENY",
 "Без этой защиты другой сайт может показать ваши страницы внутри своей рамки и обманом заставить пользователя нажать кнопку.",
 ["Если сайту нужно встраивать собственные страницы, используйте SAMEORIGIN.",
  "Дополнительно задайте Content-Security-Policy: frame-ancestors 'none' (или 'self')."],
 [r"x.frame.options", r"frame.ancestors"], ["missing-x-frame-options"], ["xfo", "x-frame-options"])
header(
 "clickjacking", "Защититься от кликджекинга", "Content-Security-Policy", "frame-ancestors 'none'",
 "Кликджекинг позволяет разместить ваш сайт невидимым слоем поверх другого и перехватывать действия пользователя.",
 ["Определите, каким сайтам разрешено встраивать ваши страницы.",
  "Существующую CSP не заменяйте целиком: добавьте в неё директиву frame-ancestors. Дополнительно отправляйте X-Frame-Options."],
 [r"clickjack", r"кликджекинг"], ["clickjacking"], ["clickjacking"], category="headers")
header(
 "nosniff", "Запретить угадывание типа содержимого", "X-Content-Type-Options", "nosniff",
 "Заголовок не даёт браузеру интерпретировать файл как другой тип содержимого и запускать его как скрипт.",
 ["Проверьте, что сервер возвращает правильный Content-Type для всех файлов."],
 [r"x.content.type.options", r"x_content_type", r"mime.sniff"], ["missing-x-content-type-options"], ["nosniff"])
header(
 "referrer", "Настроить Referrer-Policy", "Referrer-Policy", "strict-origin-when-cross-origin",
 "Браузер может передавать адрес текущей страницы, включая служебные параметры, сторонним сайтам.",
 ["Для особенно приватных страниц можно использовать no-referrer."],
 [r"referrer.policy", r"referer.policy"], ["missing-referrer-policy"], ["referrer-policy"])
header(
 "permissions", "Ограничить доступ к функциям браузера", "Permissions-Policy",
 "camera=(), microphone=(), geolocation=()",
 "Политика отключает ненужные сайту функции браузера и ограничивает возможности встроенных страниц.",
 ["Разрешите только те функции, которые действительно нужны сайту, например geolocation=(self)."],
 [r"permissions.policy", r"feature.policy"], ["missing-permissions-policy"], ["permissions-policy"])

add("banner", "Скрыть сведения о сервере",
 "Название и версия сервера или платформы помогают подобрать известные уязвимости используемых компонентов.",
 ["Скрывайте версии сервера и отключите заголовок X-Powered-By.",
  "Удалите лишние диагностические заголовки на прокси и в приложении.",
  "Всё равно продолжайте обновлять сервер: скрытие заголовков само по себе не устраняет уязвимости."],
 {
  "nginx": "# В блоке http или server:\nserver_tokens off;\nproxy_hide_header X-Powered-By;\nfastcgi_hide_header X-Powered-By;",
  "apache": "# В общей конфигурации Apache:\nServerTokens Prod\nServerSignature Off\n\n# В .htaccess (mod_headers):\nHeader always unset X-Powered-By\nHeader unset X-Powered-By",
  "caddy": "header {\n    -Server\n    -X-Powered-By\n}",
  "cloudflare": "Rules → Overview → Create rule → Response Header Transform Rule\nAction: Remove — X-Powered-By\nЗаголовок Server на стороне Cloudflare можно настроить функцией Managed Transforms (доступность зависит от тарифа).",
  "express": "app.disable('x-powered-by');",
  "fastapi": "uvicorn app.main:app --no-server-header",
  "django": "# Удалите заголовки перед Django, на уровне nginx, Apache или Caddy.",
 },
 links=[link(*OWASP_HEADERS), link("MDN: Server", MDN + "Server")],
 patterns=[r"(раскрыт|раскрытие|утечка|обнаружен).*(заголов|server|x-powered|x-aspnet)", r"x.powered.by", r"x.aspnet", r"server (header|banner|version|leaks?)", r"web server is sending", r"server sends", r"application error disclosure"],
 types=["banner"])

add("cors", "Ограничить межсайтовые запросы CORS",
 "Слишком широкая политика CORS может позволить чужому сайту читать ответы вашего API от имени пользователя.",
 ["Составьте список доверенных источников (схема, домен и порт).",
  "Возвращайте Access-Control-Allow-Origin только для точного совпадения с этим списком; не отражайте произвольный Origin.",
  "Не сочетайте разрешённые учётные данные с символом * . Добавьте Vary: Origin, если ответ зависит от источника."],
 {
 "nginx": '# В блоке http:\nmap $http_origin $cors_origin {\n    default "";\n    "https://app.example.com" $http_origin;\n}\n# В блоке server:\nadd_header Access-Control-Allow-Origin $cors_origin always;\nadd_header Vary Origin always;',
 "apache": 'SetEnvIf Origin "^https://app\\.example\\.com$" CORS_ORIGIN=https://app.example.com\nHeader always unset Access-Control-Allow-Origin\nHeader always set Access-Control-Allow-Origin "%{CORS_ORIGIN}e" env=CORS_ORIGIN\nHeader always merge Vary Origin',
 "caddy": '@trusted header Origin https://app.example.com\nheader {\n    Vary Origin\n}\nheader @trusted Access-Control-Allow-Origin "https://app.example.com"',
 "cloudflare": "Rules → Response Header Transform Rules\n1. Для остальных запросов удалите ранее добавленный Cloudflare заголовок Access-Control-Allow-Origin; также уберите лишний заголовок на исходном сервере.\n2. Когда http.request.headers[\"origin\"][0] eq \"https://app.example.com\",\n   Set static: Access-Control-Allow-Origin = https://app.example.com.\nНадёжнее настраивать CORS непосредственно в приложении.",
 "express": "const cors = require('cors'); // npm install cors\napp.use(cors({\n  origin: ['https://app.example.com'],\n  credentials: true,\n  methods: ['GET', 'POST'],\n}));",
 "fastapi": "from fastapi.middleware.cors import CORSMiddleware\n\napp.add_middleware(\n    CORSMiddleware,\n    allow_origins=['https://app.example.com'],\n    allow_credentials=True,\n    allow_methods=['GET', 'POST'],\n)",
 "django": "# pip install django-cors-headers\nCORS_ALLOWED_ORIGINS = ['https://app.example.com']\nCORS_ALLOW_ALL_ORIGINS = False\nCORS_ALLOW_CREDENTIALS = True",
 },
 verify="curl -sS -D - -o /dev/null -H 'Origin: https://untrusted.example' {url}",
 links=[link("MDN: CORS", "https://developer.mozilla.org/en-US/docs/Web/HTTP/CORS"),link(*OWASP_HEADERS)],
 category="web",patterns=[r"\bcors\b",r"cross.origin resource",r"cross.domain",r"access.control.allow.origin"],templates=["cors-"],types=["cors"],tools=["cors"])

add("cookies","Защитить cookie",
 "Cookie без защитных атрибутов могут передаваться по незашифрованному соединению, читаться скриптами или отправляться с чужих сайтов.",
 ["Установите Secure для cookie, которые передаются только по HTTPS.",
  "Установите HttpOnly для сессионных cookie, если к ним не должен обращаться JavaScript.",
  "Используйте SameSite=Lax или Strict. SameSite=None допустим только вместе с Secure.",
  "Выйдите из существующих сессий или выпустите новые cookie после изменения."],
 {
 "nginx":"proxy_cookie_flags ~ secure httponly samesite=lax; # nginx 1.19.3+",
 "apache":'Header always edit Set-Cookie "(?i)^((?:(?!;\\s*secure).)*)$" "$1; Secure; HttpOnly; SameSite=Lax"',
 "caddy":"# Надёжнее всего задавать атрибуты cookie в самом приложении.\n# Пример проверки заголовка:\n# curl -sSI https://example.com/login",
 "cloudflare":"SSL/TLS → Overview → Full (strict)\nSSL/TLS → Edge Certificates → Always Use HTTPS: On\nАтрибуты Set-Cookie задавайте на исходном сервере или в приложении.",
 "express":"res.cookie('session', sessionId, {\n  secure: true,\n  httpOnly: true,\n  sameSite: 'lax',\n  path: '/',\n});",
 "fastapi":"response.set_cookie(\n    key='session', value=session_id,\n    secure=True, httponly=True, samesite='lax', path='/',\n)",
 "django":"SESSION_COOKIE_SECURE = True\nSESSION_COOKIE_HTTPONLY = True\nSESSION_COOKIE_SAMESITE = 'Lax'\nCSRF_COOKIE_SECURE = True\nCSRF_COOKIE_SAMESITE = 'Lax'",
 },
 verify="curl -sS -D - -o /dev/null {url}",
 links=[link("MDN: Set-Cookie","https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie"),link("OWASP: Session Management",OWASP+"Session_Management_Cheat_Sheet.html")],
 category="web",patterns=[r"cookie",r"httponly",r"samesite"],templates=["cookie-"],types=["cookie"])

TLS_SNIPPETS = {
 "nginx":"ssl_protocols TLSv1.2 TLSv1.3;\nssl_ciphers 'ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305';\nssl_prefer_server_ciphers off;",
 "apache":"# В VirtualHost :443 конфигурации Apache:\nSSLEngine on\nSSLProtocol -all +TLSv1.2 +TLSv1.3\nSSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384",
 "caddy":"example.com {\n    tls {\n        protocols tls1.2 tls1.3\n    }\n}",
 "cloudflare":"SSL/TLS → Edge Certificates\nMinimum TLS Version: TLS 1.2\nTLS 1.3: On\n\nSSL/TLS → Overview\nEncryption mode: Full (strict)",
}
add("tls_weak","Отключить устаревшие протоколы и шифры TLS",
 "Устаревшие протоколы и слабые шифры ухудшают защиту данных между пользователем и сервером.",
 ["Оставьте только TLS 1.2 и TLS 1.3 и современные шифры AEAD.",
  "Проверьте настройки как на исходном сервере, так и на CDN.",
  "Проверьте конфигурацию и перезагрузите сервер; убедитесь, что нужные клиенты продолжают подключаться."],
 TLS_SNIPPETS,
 verify="curl -sS -v -o /dev/null --tlsv1.2 --tls-max 1.2 {origin}/ ; curl -sS -v -o /dev/null --tlsv1.3 {origin}/",
 links=[link("OWASP: TLS",OWASP+"Transport_Layer_Security_Cheat_Sheet.html"),link("SSL Labs","https://github.com/ssllabs/research/wiki/SSL-and-TLS-Deployment-Best-Practices")],
 category="tls",
 patterns=[r"устаревший протокол",r"\btls:?\s*(tls1($|_)|tls1_1|ssl)",r"\btls\s*1(\.0|\.1)?\b.*(enabled|deprecated)",r"\bsslv?[23]\b",r"weak.*cipher",r"sweet32",r"\bbeast",r"lucky13",r"poodle",r"\brc4\b",r"\b3des\b",r"heartbleed",r"robots?_?tls",r"cipher",r"deprecated.*protocol",r"tls.*deprecated",r"weak.*protocol"],
 templates=["tls-version","deprecated-tls","ssl-"],types=["tls","weak-tls"])

add("certificate","Обновить сертификат TLS",
 "Просроченный или недоверенный сертификат не позволяет браузеру убедиться, что он подключён к настоящему сайту.",
 ["Выпустите сертификат у доверенного удостоверяющего центра, например Let's Encrypt.",
  "Установите полный комплект: сертификат сервера и промежуточную цепочку.",
  "Включите автоматическое продление и проверьте срок действия."],
 {
 "nginx":"# sudo certbot --nginx -d example.com\nssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;\nssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;\n\n# Проверка автопродления:\n# sudo certbot renew --dry-run",
 "apache":"# sudo certbot --apache -d example.com\nSSLEngine on\nSSLCertificateFile /etc/letsencrypt/live/example.com/fullchain.pem\nSSLCertificateKeyFile /etc/letsencrypt/live/example.com/privkey.pem",
 "caddy":"example.com {\n    reverse_proxy 127.0.0.1:8000\n}",
 "cloudflare":"SSL/TLS → Edge Certificates: проверьте статус сертификата.\nSSL/TLS → Overview: Full (strict).\nОбновите также сертификат исходного сервера.",
 },
 verify="curl -sS -v -o /dev/null {origin}/",
 links=[link("OWASP: TLS",OWASP+"Transport_Layer_Security_Cheat_Sheet.html"),link("MDN: Transport Layer Security","https://developer.mozilla.org/en-US/docs/Web/Security/Transport_Layer_Security")],
 category="tls",patterns=[r"cert.*expir",r"expir.*cert",r"self.signed",r"самоподпис",r"просроч.*сертификат",r"сертификат.*(ист[её]к|просроч)",r"cert_chain",r"certificate.*(invalid|untrusted|mismatch)",r"cert_trust(?!_wildcard)",r"cert_revoked"],
 templates=["ssl-expired","expired-","self-signed-"],types=["certificate"])

add("https","Перевести сайт на HTTPS",
 "Передача страниц по HTTP позволяет перехватывать или изменять данные в сети.",
 ["Установите действительный сертификат TLS.",
  "Настройте перенаправление всех HTTP-запросов на HTTPS.",
  "После проверки включите HSTS."],
 {
 "nginx":"server {\n    listen 80;\n    server_name example.com;\n    return 301 https://$host$request_uri;\n}",
 "apache":"RewriteEngine On\nRewriteCond %{HTTPS} off\nRewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]",
 "caddy":"# Caddy автоматически перенаправляет HTTP на HTTPS:\nexample.com {\n    reverse_proxy 127.0.0.1:8000\n}",
 "cloudflare":"SSL/TLS → Edge Certificates → Always Use HTTPS: On\nSSL/TLS → Overview: Full (strict)",
 "django":"SECURE_SSL_REDIRECT = True\n# Только если доверенный прокси всегда перезаписывает этот заголовок:\n# SECURE_PROXY_SSL_HEADER = ('HTTP_X_FORWARDED_PROTO', 'https')",
 },
 links=[link("MDN: HTTPS","https://developer.mozilla.org/en-US/docs/Glossary/HTTPS")],
 category="tls",patterns=[r"без tls",r"без https",r"отсутствует https",r"http to https",r"no https",r"https not",r"mixed content"],types=["https"])

def deny(key,title,why,steps,nginx,apache,cf_expr,extra=None,verify="curl -sS -o /dev/null -w '%{http_code}\\n' {url}",
         patterns=(),templates=(),types=(),links=None,caddy=None):
 snippets={
  "nginx":nginx,
  "apache":apache,
  "caddy":caddy or ("@blocked path /.git /.git/*\nrespond @blocked 404"),
  "cloudflare":"Security → WAF → Custom rules → Create rule\nExpression: "+cf_expr+"\nAction: Block\nТакже закройте ресурс на исходном сервере.",
 }
 if extra: snippets.update(extra)
 add(key,title,why,steps,snippets,verify=verify,
     links=links or [link("OWASP: Web Security Testing", "https://owasp.org/www-project-web-security-testing/")],
     category="exposure",patterns=patterns,templates=templates,types=types)

deny("git","Закрыть доступ к каталогу .git",
 "Публичный каталог Git может раскрыть исходный код, историю изменений и сохранённые в них секреты.",
 ["Немедленно закройте доступ к .git и .svn на веб-сервере.",
  "Если в истории были секреты, сначала отзовите и замените их.",
  "При развёртывании публикуйте только собранные файлы, без служебных каталогов.",
  "Очистите кэш CDN для этих адресов."],
 "location ~ /\\.(git|svn|hg)(/|$) {\n    return 404;\n}",
 'RedirectMatch 404 /\\.(git|svn|hg)(/|$)',
 'http.request.uri.path contains "/.git"',
 extra={"express":"// Раздавайте только отдельную публичную папку:\napp.use(express.static('public'));\napp.use(express.static('assets', { dotfiles: 'deny' }));"},
 patterns=[r"\.git\b",r"\bgit (repository|config|exposure)",r"\.svn\b"],templates=["git-","exposed-git"],types=["git"])

deny("env","Закрыть доступ к файлам .env",
 "Файл окружения обычно содержит пароли, ключи API и параметры подключения к базе данных.",
 ["Немедленно закройте публичный доступ к файлу.",
  "Если файл был доступен, отзовите и замените все секреты из него.",
  "Храните настройки вне публичного каталога сайта и очистите кэш CDN.",
  "Проверьте журналы доступа за время, когда файл мог быть открыт."],
 "location ~ /\\.(env)(\\.|/|$) {\n    return 404;\n}",
 '<FilesMatch "^\\.env(\\..*)?$">\n    Require all denied\n</FilesMatch>',
 'http.request.uri.path contains "/.env"',
 caddy="@env {\n    path /.env /.env.* /.env/*\n}\nrespond @env 404",
 extra={"fastapi":"from fastapi.staticfiles import StaticFiles\n\n# В каталоге public не должно быть файлов .env.\napp.mount('/static', StaticFiles(directory='public'), name='static')",
        "express":"app.use('/static', express.static('public', { dotfiles: 'deny' }));"},
 patterns=[r"(^|[^a-z0-9_])\.env\b",r"environment file",r"actuator/env"],templates=["env-","exposed-env","dotenv"],types=["env"])

deny("backups","Удалить публичные резервные копии",
 "Резервные копии могут содержать базу данных, исходный код и персональные данные.",
 ["Если копия была доступна, отзовите содержащиеся в ней ключи и пароли.",
  "Перенесите резервные копии в закрытое хранилище вне каталога сайта.",
  "Запретите веб-серверу отдавать архивы и дампы из служебных каталогов.",
  "Очистите кэш CDN."],
 "location ~* \\.(bak|backup|old|sql|swp|orig)$ {\n    return 404;\n}\nlocation ~ ~$ { return 404; }",
 '<FilesMatch "\\.(bak|backup|old|sql|swp|orig)$">\n    Require all denied\n</FilesMatch>',
 'http.request.uri.path matches ".*\\.(bak|sql|old|backup)$"',
 caddy="@backup path *.bak *.backup *.old *.sql *.swp *.orig\nrespond @backup 404",
 patterns=[r"backup",r"резервн",r"б[эе]кап",r"\.(bak|sql|old|swp|orig)\b",r"/(backup|dump|database)\."],
 templates=["backup-","exposed-backup"],types=["backup"])

add("directory","Отключить просмотр каталогов",
 "Список файлов каталога раскрывает структуру сайта и может показать случайно опубликованные файлы.",
 ["Отключите автоматическое создание списка файлов.",
  "Удалите из публичных каталогов ненужные файлы.",
  "Проверьте загрузки пользователей и служебные папки."],
 {"nginx":"autoindex off;","apache":"Options -Indexes",
  "caddy":"# Уберите директиву browse из file_server:\nfile_server",
  "cloudflare":"Cloudflare не создаёт список файлов исходного сервера.\nОтключите directory listing на исходном сервере, затем очистите кэш:\nCaching → Configuration → Purge Cache.",
  "express":"app.use('/static', express.static('public', {\n  index: false,\n  dotfiles: 'deny',\n}));",
  "fastapi":"from starlette.staticfiles import StaticFiles\n\n# Без автоиндексации:\napp.mount('/static', StaticFiles(directory='public', html=False))"},
 verify="curl -sS -D - -o /dev/null {url}",
 links=[link("OWASP: Directory indexing","https://owasp.org/www-project-web-security-testing/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Enumerate_Applications_on_Webserver")],
 category="exposure",patterns=[r"directory (listing|index|browsing)",r"index of",r"листинг",r"список файлов каталога",r"просмотр каталог"],templates=["directory-listing"],types=["directory-listing"])

add("admin","Ограничить доступ к панели администрирования",
 "Публично доступная административная панель увеличивает риск подбора паролей и несанкционированного доступа.",
 ["Оставьте доступ к панели только из доверенной сети, VPN или через дополнительную защиту.",
  "Включите многофакторную аутентификацию и ограничение попыток входа.",
  "Отключите стандартные учётные записи и обновите программное обеспечение панели."],
 {"nginx":"location /admin/ {\n    allow 203.0.113.10;\n    deny all;\n    proxy_pass http://127.0.0.1:8000;\n}",
  "apache":"# В Apache VirtualHost; замените адрес на свой:\n<Location \"/admin/\">\n    Require ip 203.0.113.10\n</Location>",
  "caddy":"@admin path /admin /admin/*\nbasic_auth @admin {\n    # Создайте хеш: caddy hash-password\n    admin $2a$14$REPLACE_WITH_GENERATED_HASH\n}",
  "cloudflare":"Cloudflare Zero Trust → Access → Applications\nAdd an application → Self-hosted\nPath: admin\nPolicy: Allow — только нужные пользователи с MFA",
  "express":"app.use('/admin', (req, res, next) => {\n  if (!req.user?.isAdmin) return res.sendStatus(403);\n  next();\n});",
  "django":"# Ограничьте доступ к django-admin на уровне прокси.\n# Дополнительно включите двухфакторную аутентификацию администраторов."},
 links=[link("OWASP: Authentication",OWASP+"Authentication_Cheat_Sheet.html"),link("OWASP: Authorization",OWASP+"Authorization_Cheat_Sheet.html")],
 category="access",patterns=[r"/admin(istrator)?\b",r"/wp-admin",r"/wp-login",r"admin (panel|page|interface|login)",r"админ",r"phpmyadmin",r"default (login|credential)",r"server-status"],
 templates=["admin-","exposed-admin","default-logins"],types=["admin"])

add("phpinfo","Удалить страницы диагностики PHP",
 "Страница phpinfo раскрывает настройки PHP, пути на сервере и иногда переменные окружения.",
 ["Удалите диагностические файлы с рабочего сервера.",
  "Отключите вывод ошибок PHP пользователям.",
  "Если на странице были видны секреты, замените их."],
 {"nginx":"location ~* /(phpinfo|info|test)\\.php$ {\n    return 404;\n}",
  "apache":'<FilesMatch "^(phpinfo|info|test)\\.php$">\n    Require all denied\n</FilesMatch>\n\n; В php.ini:\ndisplay_errors = Off\nexpose_php = Off',
  "caddy":"@phpinfo path /phpinfo.php /info.php /test.php\nrespond @phpinfo 404",
  "cloudflare":"Security → WAF → Custom rules\nExpression: http.request.uri.path in {\"/phpinfo.php\"}\nAction: Block\nУдалите сам файл на исходном сервере."},
 links=[link("OWASP: Web Security Testing","https://owasp.org/www-project-web-security-testing/")],
 category="exposure",patterns=[r"phpinfo",r"php (info|information)",r"test\.php"],templates=["phpinfo"],types=["phpinfo"])

add("ports","Закрыть ненужные сетевые порты",
 "Каждая доступная из интернета служба увеличивает поверхность атаки.",
 ["Проверьте на самом сервере, какие службы слушают порты: sudo ss -lntup.",
  "Остановите ненужные службы, а внутренние привяжите к 127.0.0.1.",
  "Закройте лишние порты межсетевым экраном. Перед изменением сохраните себе доступ по SSH.",
  "Для административного доступа используйте VPN или разрешённые IP-адреса."],
 {"nginx":"# Публикуйте приложение только через обратный прокси:\nserver {\n    listen 443 ssl;\n    server_name example.com;\n    location / {\n        proxy_pass http://127.0.0.1:8000;\n    }\n}",
  "cloudflare":"# Публикуйте только необходимые веб-службы.\n# На исходном сервере разрешите входящий веб-трафик только от Cloudflare\n# либо используйте Cloudflare Tunnel.",
  "app":"# Сначала разрешите необходимые подключения:\nsudo ufw allow 22/tcp\nsudo ufw allow 80/tcp\nsudo ufw allow 443/tcp\nsudo ufw default deny incoming\nsudo ufw enable\nsudo ufw status verbose",
  "fastapi":"uvicorn app.main:app --host 127.0.0.1 --port 8000"},
 verify="curl --connect-timeout 5 -sS -D - -o /dev/null {url}",
 links=[link("OWASP: Attack Surface Analysis","https://owasp.org/www-community/Attack_Surface_Analysis_Cheat_Sheet")],
 category="network",patterns=[r"открыт.*порт",r"\bпорт\s+\d+",r"порт\s+\d+",r"\(порт \d+\)",r"\b\d+/tcp\b",r"open port"],
 types=["port"],tools=["nmap","nmap_deep"])

add("outdated","Обновить устаревшее программное обеспечение",
 "Устаревшие версии и обнаруженные уязвимости могут содержать известные ошибки безопасности.",
 ["Определите точную версию компонента на сервере и проверьте сообщение производителя.",
  "Сделайте резервную копию и установите поддерживаемую версию с исправлениями.",
  "Если обновиться сразу нельзя, временно ограничьте доступ к уязвимому компоненту.",
  "Проверьте работу сайта и запустите повторное сканирование."],
 {"nginx":"sudo apt update\nsudo apt install --only-upgrade nginx\nsudo nginx -t && sudo systemctl reload nginx",
  "apache":"sudo apt update\nsudo apt install --only-upgrade apache2\nsudo apachectl configtest && sudo systemctl reload apache2",
  "caddy":"# Обновите Caddy официальным пакетом или новой версией образа.\ncaddy validate --config /etc/caddy/Caddyfile\nsudo systemctl reload caddy",
  "cloudflare":"Security → WAF → Managed rules\nВключите управляемые правила как временную дополнительную защиту.\nОни не заменяют обновление программного обеспечения.",
  "express":"npm outdated\nnpm audit\nnpm update\n# Затем проверьте тесты и разверните lock-файл.",
  "fastapi":"python -m pip list --outdated\npython -m pip install --upgrade fastapi uvicorn\n# Зафиксируйте проверенные версии в requirements.txt.",
  "django":"python -m pip install --upgrade Django\npython manage.py check --deploy"},
 links=[link("OWASP: Vulnerable and Outdated Components","https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/")],
 category="software",patterns=[r"\bcve-\d{4}-\d+",r"outdated",r"obsolete",r"устаревш",r"vulnerable (version|js|javascript)",r"end.of.life",r"\beol\b",r"known vulnerability"],
 templates=["cve-"],types=["outdated","cve"])

add("xss","Защитить приложение от XSS",
 "Межсайтовый скриптинг позволяет выполнить чужой код в браузере пользователя и изменить содержимое страницы.",
 ["Экранируйте все недоверенные данные с учётом места вывода: HTML, атрибут, JavaScript или URL.",
  "Вставляйте текст через textContent; избегайте innerHTML для недоверенных данных.",
  "Если приложение принимает HTML, очищайте его проверенной библиотекой.",
  "Добавьте строгую Content-Security-Policy и регрессионные тесты безопасного вывода."],
 {"nginx":'add_header Content-Security-Policy "default-src \'self\'; object-src \'none\'; base-uri \'self\'" always;\nadd_header X-Content-Type-Options "nosniff" always;',
  "apache":"Header always set X-Content-Type-Options \"nosniff\"",
  "express":"// Используйте экранирование шаблонизатора (EJS):\n// <p><%= value %></p>\n\n// В браузере:\nelement.textContent = userValue;",
  "fastapi":"from html import escape\nfrom fastapi.responses import HTMLResponse\n\n@app.get('/hello', response_class=HTMLResponse)\ndef hello(name: str = ''):\n    return '<p>' + escape(name, quote=True) + '</p>'",
  "django":"<!-- Автоматическое экранирование включено по умолчанию -->\n<p>{{ value }}</p>\n<!-- Не используйте |safe и mark_safe для недоверенных данных. -->"},
 links=[link("OWASP: XSS Prevention",OWASP+"Cross_Site_Scripting_Prevention_Cheat_Sheet.html"),link("MDN: XSS","https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/XSS")],
 category="web",patterns=[r"\bxss\b",r"cross.site scripting",r"межсайтов.*скрипт"],templates=["xss-","reflected-xss","stored-xss"],types=["xss"],tools=["dalfox"])

add("sqli","Использовать параметризованные запросы к базе данных",
 "SQL-инъекция позволяет изменить логику запроса к базе данных и получить доступ к данным или изменить их.",
 ["Замените сборку SQL-запросов из строк на параметризованные запросы или ORM.",
  "Имена столбцов и направления сортировки выбирайте из фиксированного списка разрешённых значений.",
  "Дайте учётной записи приложения только минимально необходимые права в базе данных.",
  "Проверьте похожие запросы в остальном коде и закройте подробные ошибки базы данных от пользователей."],
 {"express":"const result = await pool.query(\n  'SELECT id, name FROM users WHERE id = $1',\n  [req.query.id]\n);",
  "fastapi":"from sqlalchemy import text\n\nrow = connection.execute(\n    text('SELECT id, name FROM users WHERE id = :id'),\n    {'id': user_id},\n).fetchone()",
  "django":"from django.db import connection\n\nusers = User.objects.filter(username=username)\n\nwith connection.cursor() as cursor:\n    cursor.execute(\n        'SELECT id, username FROM auth_user WHERE username = %s',\n        [username],\n    )"},
 links=[link("OWASP: SQL Injection Prevention",OWASP+"SQL_Injection_Prevention_Cheat_Sheet.html")],
 category="web",patterns=[r"\bsql\b.*inj",r"\bsqli\b",r"sql.инъекц",r"инъекц.*sql"],templates=["sqli-","sql-injection"],types=["sqli"],tools=["sqlmap"])

add("cmdi","Исключить небезопасный запуск системных команд",
 "Если пользовательские данные попадают в системную команду, это может привести к выполнению посторонних действий на сервере.",
 ["Замените вызовы системных команд безопасными возможностями стандартной библиотеки.",
  "Если запуск программы необходим, передавайте фиксированный список аргументов без командной оболочки.",
  "Проверяйте пользовательские значения по списку разрешённых.",
  "Запускайте приложение с минимальными правами."],
 {"express":"const { execFile } = require('child_process');\n\n// Имя разрешено только из заданного набора.\nconst allowed = new Set(['status', 'version']);\nif (!allowed.has(action)) throw new Error('Недопустимое действие');\nexecFile('/usr/bin/git', [action === 'version' ? '--version' : 'status'],\n  { shell: false }, callback);",
  "fastapi":"import subprocess\n\ncommands = {\n    'version': ['/usr/bin/git', '--version'],\n    'status': ['/usr/bin/git', 'status', '--short'],\n}\nif action not in commands:\n    raise ValueError('Недопустимое действие')\nsubprocess.run(commands[action], shell=False, check=True, timeout=10)",
  "django":"# Используйте встроенные функции Python вместо системных команд.\nfrom pathlib import Path\n\nfiles = [p.name for p in Path(settings.MEDIA_ROOT).iterdir()]"},
 links=[link("OWASP: OS Command Injection Defense",OWASP+"OS_Command_Injection_Defense_Cheat_Sheet.html")],
 category="web",patterns=[r"инъекц.*команд",r"command (injection|execution)",r"os.command",r"\brce\b",r"remote code execution"],
 templates=["cmdi-","command-injection"],types=["cmdi"],tools=["commix"])

add("waf","Подключить межсетевой экран веб-приложений",
 "WAF даёт дополнительный уровень фильтрации вредоносных HTTP-запросов, но не заменяет исправление ошибок приложения.",
 ["Выберите WAF или включите его у существующего CDN.",
  "Сначала наблюдайте за срабатываниями в режиме журналирования.",
  "Настройте исключения для ложных срабатываний и переключите правила в режим блокировки.",
  "Ограничьте прямой доступ к исходному серверу в обход WAF."],
 {"nginx":"# Пример подключения собранного ModSecurity 3 для nginx:\nmodsecurity on;\nmodsecurity_rules_file /etc/nginx/modsecurity/main.conf;\n\n# В main.conf подключите ModSecurity и OWASP Core Rule Set.",
  "apache":"SecRuleEngine DetectionOnly\nIncludeOptional /etc/modsecurity/crs/crs-setup.conf\nIncludeOptional /etc/modsecurity/crs/rules/*.conf\n# После настройки: SecRuleEngine On",
  "caddy":"# Используйте сборку Caddy с модулем Coraza\n# или подключите внешний WAF перед Caddy.\nexample.com {\n    reverse_proxy 127.0.0.1:8080\n}",
  "cloudflare":"DNS → Records: включите Proxied (оранжевое облако).\nSecurity → WAF → Managed rules: включите доступные управляемые правила.\nSecurity → Events: проверьте срабатывания."},
 links=[link("OWASP: Web Application Firewall", "https://owasp.org/www-community/Web_Application_Firewall"),link("OWASP Core Rule Set","https://coreruleset.org/")],
 category="network",patterns=[r"waf не обнаружен",r"waf (not detected|absent|missing)",r"no waf",r"отсутствует waf"],types=["waf-absent"])

add("subdomains","Проверить найденные поддомены",
 "Забытые поддомены могут указывать на устаревшие службы или на освободившиеся ресурсы сторонних сервисов.",
 ["Составьте список всех поддоменов и назначьте каждому владельца.",
  "Удалите DNS-записи, указывающие на неиспользуемые сервисы.",
  "Ограничьте доступ к внутренним и тестовым поддоменам.",
  "Обновите и проверьте оставшиеся публичные службы."],
 {"nginx":"# Отклоняйте запросы к неизвестным именам:\nserver {\n    listen 80 default_server;\n    server_name _;\n    return 444;\n}",
  "apache":"# Первый виртуальный хост должен отклонять неизвестные имена:\n<VirtualHost *:80>\n    ServerName invalid.local\n    <Location />\n        Require all denied\n    </Location>\n</VirtualHost>",
  "caddy":"# Перечислите только используемые домены:\nwww.example.com {\n    reverse_proxy 127.0.0.1:8000\n}",
  "cloudflare":"DNS → Records\nПросмотрите записи A, AAAA и CNAME.\nУдалите устаревшие записи и закройте тестовые сайты через Cloudflare Access."},
 verify="curl -sS -D - -o /dev/null {url}",
 links=[link("OWASP: Web Security Testing","https://owasp.org/www-project-web-security-testing/")],
 category="network",patterns=[r"поддомен",r"subdomain",r"takeover",r"dangling"],templates=["subdomain-","takeover-"],types=["subdomain"],tools=["subfinder"])

add("secrets","Сначала заменить утёкшие секреты",
 "Раскрытые ключи и пароли могут дать посторонним доступ к вашим сервисам и данным.",
 ["Сначала отзовите и замените все раскрытые ключи, токены и пароли. Не ограничивайтесь удалением файла.",
  "Проверьте журналы использования старых секретов и завершите подозрительные сессии.",
  "Удалите секреты из публичных файлов и репозитория; храните новые значения в менеджере секретов.",
  "Включите проверку на секреты перед отправкой изменений в репозиторий."],
 {"nginx":"location ~* /(id_rsa|id_ed25519|wp-config\\.php|credentials)$ {\n    return 404;\n}\nlocation ^~ /.aws/ { return 404; }",
  "cloudflare":"Security → WAF → Custom rules: заблокируйте доступ к раскрытому файлу.\nCaching → Configuration → Purge Cache: очистите кэш для этого адреса.\nЭто не заменяет замену секретов.",
  "express":"const apiKey = process.env.API_KEY;\nif (!apiKey) throw new Error('Не задан API_KEY');",
  "fastapi":"import os\n\napi_key = os.environ.get('API_KEY')\nif not api_key:\n    raise RuntimeError('Не задан API_KEY')",
  "django":"import os\n\nSECRET_KEY = os.environ['DJANGO_SECRET_KEY']\n\n# .gitignore:\n# .env\n# *.pem"},
 links=[link("OWASP: Secrets Management",OWASP+"Secrets_Management_Cheat_Sheet.html"),link("GitHub: Removing sensitive data","https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository")],
 category="exposure",patterns=[r"secret",r"секрет",r"api.?key",r"access.?key",r"private.?key",r"id_rsa",r"\.aws/",r"credentials",r"wp-config",r"утечк.*токен",r"leaked",r"exposed.*token",r"password.*disclos"],
 templates=["secrets-","exposed-secret","aws-","generic-api"],types=["secret","secrets"],tools=["gitleaks"])

add("security_txt","Опубликовать security.txt",
 "Файл security.txt помогает исследователям сообщить вам об уязвимости по правильному каналу.",
 ["Создайте файл /.well-known/security.txt с контактным адресом и сроком действия.",
  "Укажите срок действия не слишком далеко в будущем и обновляйте файл заранее.",
  "Отдавайте файл по HTTPS с типом text/plain."],
 {"nginx":'location = /.well-known/security.txt {\n    root /var/www/example;\n    default_type text/plain;\n    try_files $uri =404;\n}',
  "apache":'AddType text/plain .txt\n# Поместите файл в:\n# /document-root/.well-known/security.txt',
  "caddy":"handle /.well-known/security.txt {\n    root * /var/www/example\n    header Content-Type \"text/plain; charset=utf-8\"\n    file_server\n}",
  "cloudflare":"Security → Settings → Security.txt (если доступно)\nИли Rules → Transform Rules → Modify Response Header:\nFor path /.well-known/security.txt, Set static Content-Type = text/plain; charset=utf-8\nСам файл разместите на исходном сервере.",
  "fastapi":"from fastapi import FastAPI\nfrom fastapi.responses import PlainTextResponse\n\n@app.get('/.well-known/security.txt', response_class=PlainTextResponse)\ndef security_txt():\n    return 'Contact: mailto:security@example.com\\nExpires: 2027-12-31T23:59:59Z\\n'",
  "express":"app.get('/.well-known/security.txt', (req, res) => {\n  res.type('text/plain').send([\n    'Contact: mailto:security@example.com',\n    'Expires: 2027-12-31T23:59:59Z',\n    '',\n  ].join('\\n'));\n});",
  "django":"from django.http import HttpResponse\n\ndef security_txt(request):\n    return HttpResponse(\n        'Contact: mailto:security@example.com\\nExpires: 2027-12-31T23:59:59Z\\n',\n        content_type='text/plain',\n    )"},
 verify="curl -sS {origin}/.well-known/security.txt",
 links=[link("RFC 9116: security.txt","https://www.rfc-editor.org/rfc/rfc9116.html"),link("securitytxt.org","https://securitytxt.org/")],
 category="configuration",patterns=[r"security\.txt",r"security-txt"],templates=["security-txt"],types=["security-txt"])

# Additional informational findings produced by this scanner.
add("waf_present","Проверить актуальность обнаруженного WAF",
 "Обнаруженный WAF является дополнительным защитным слоем. Само его наличие не является уязвимостью.",
 ["Убедитесь, что этот WAF установлен и управляется вами.",
  "Поддерживайте правила в актуальном состоянии и просматривайте журнал блокировок."],
 {"cloudflare":"Security → WAF → Managed rules\nSecurity → Events → проверьте заблокированные запросы"},
 links=[link("OWASP: Web Application Firewall","https://owasp.org/www-community/Web_Application_Firewall")],
 category="inventory",patterns=[r"обнаружен waf",r"waf detected"],types=["waf-present"])

add("inventory","Поддерживать учёт обнаруженных технологий",
 "Сведения о технологиях помогают вести учёт компонентов; публичные сведения о версиях также облегчают поиск известных уязвимостей.",
 ["Сверьте обнаруженные компоненты со списком используемого программного обеспечения.",
  "Проверьте, что каждый компонент поддерживается и обновлён.",
  "Скройте лишние сведения о версиях и удалите неиспользуемые компоненты."],
 {"nginx":"server_tokens off;\nproxy_hide_header X-Powered-By;",
  "apache":"ServerTokens Prod\nServerSignature Off\nHeader always unset X-Powered-By",
  "caddy":"header {\n    -Server\n    -X-Powered-By\n}",
  "express":"app.disable('x-powered-by');"},
 links=[link(*OWASP_HEADERS),link("OWASP: Vulnerable and Outdated Components","https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/")],
 category="inventory",patterns=[r"технологии сайта",r"fingerprint",r"^http ответ",r"^http status"],types=["inventory"],tools=["whatweb","httpx"])

add("robots","Проверить публичные файлы для поисковых роботов",
 "robots.txt и карта сайта доступны всем и не ограничивают доступ к закрытым разделам.",
 ["Проверьте, что в этих файлах нет ссылок на закрытые административные разделы или секреты.",
  "Защищайте закрытые разделы аутентификацией, а не правилами robots.txt."],
 {"nginx":"location = /robots.txt {\n    root /var/www/example;\n    default_type text/plain;\n}",
  "apache":'<Files "robots.txt">\n    Require all granted\n</Files>'},
 verify="curl -sS {url}",
 links=[link("RFC 9309: Robots Exclusion Protocol","https://www.rfc-editor.org/rfc/rfc9309.html")],
 category="inventory",patterns=[r"robots\.txt",r"sitemap\.xml"],types=["robots"])

add("proxy_ports","Перепроверить порты без прозрачного прокси",
 "Среда сканирования использует прозрачный прокси, поэтому результаты проверки портов могут быть недостоверными.",
 ["Проверьте список служб непосредственно на своём сервере.",
  "При необходимости запустите повторную проверку из другой доверенной сети.",
  "Не меняйте правила межсетевого экрана только на основании этого недостоверного результата."],
 {"app":"sudo ss -lntup\nsudo ufw status verbose"},
 verify="curl --connect-timeout 5 -sS -D - -o /dev/null {url}",
 links=[link("OWASP: Attack Surface Analysis","https://owasp.org/www-community/Attack_Surface_Analysis_Cheat_Sheet")],
 category="network",patterns=[r"результат портов ненадёжен"],types=["proxy-ports"])

add("discovery","Проверить обнаруженные страницы и маршруты",
 "Обнаруженный адрес сам по себе не означает уязвимость, но каждый опубликованный маршрут должен быть нужным и защищённым.",
 ["Проверьте, должен ли этот адрес быть доступен пользователям.",
  "Убедитесь, что закрытые данные требуют авторизации на сервере.",
  "Настройте ответ 404 для неизвестных служебных адресов, если сайт не должен возвращать одну и ту же страницу.",
  "Удалите или отключите тестовые и неиспользуемые маршруты."],
 {"nginx":"location / {\n    try_files $uri $uri/ =404;\n}",
  "apache":"Options -Indexes\n# Добавьте проверку авторизации для закрытых каталогов.",
  "caddy":"handle {\n    root * /var/www/example\n    file_server\n}",
  "cloudflare":"Cloudflare Zero Trust → Access → Applications\nЗакройте тестовые и служебные маршруты политикой доступа.",
  "fastapi":"from fastapi import FastAPI\n\n# Отключите публичную документацию API, если она не нужна пользователям:\napp = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)",
  "django":"DEBUG = False\nALLOWED_HOSTS = ['example.com']"},
 verify="curl -sS -D - -o /dev/null {url}",
 links=[link("OWASP: Authorization",OWASP+"Authorization_Cheat_Sheet.html")],
 category="inventory",patterns=[r"^путь отвечает:",r"^обнаружено (url|путей)",r"интересный url",r"^путь .* существует"],
 types=["discovery"],tools=["katana","ffuf"])

add("caa","Настроить DNS-запись CAA",
 "Запись CAA указывает, каким удостоверяющим центрам разрешено выпускать сертификаты для вашего домена.",
 ["Определите все удостоверяющие центры, которыми пользуетесь вы и ваш CDN.",
  "Добавьте соответствующие записи CAA в DNS.",
  "Проверьте, что автоматическое продление сертификатов продолжает работать."],
 {"cloudflare":"DNS → Records → Add record\nType: CAA\nName: @\nCA domain: letsencrypt.org\nДобавьте отдельные записи для всех остальных используемых центров.",
  "app":"# Зона DNS; замените центр на используемый вами:\nexample.com. 3600 IN CAA 0 issue \"letsencrypt.org\""},
 verify="curl -sS 'https://cloudflare-dns.com/dns-query?name={host}&type=CAA' -H 'accept: application/dns-json'",
 links=[link("Let's Encrypt: CAA","https://letsencrypt.org/docs/caa/")],
 category="tls",patterns=[r"dns_caarecord",r"\bcaa\b"],types=["caa"])

add("cert_info","Проверить параметры сертификата",
 "Сведения о сертификате и его ключах помогают убедиться, что сертификат соответствует вашим требованиям.",
 ["Проверьте срок действия, цепочку доверия и соответствие имени сайта.",
  "Оцените, нужен ли wildcard-сертификат или достаточно сертификата для отдельных имён.",
  "Защитите закрытый ключ wildcard-сертификата на всех серверах, где он установлен."],
 {"nginx":"ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;\nssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;",
  "apache":"SSLCertificateFile /etc/letsencrypt/live/example.com/fullchain.pem\nSSLCertificateKeyFile /etc/letsencrypt/live/example.com/privkey.pem",
  "caddy":"example.com {\n    reverse_proxy 127.0.0.1:8000\n}",
  "cloudflare":"SSL/TLS → Edge Certificates\nПроверьте список сертификатов и охватываемые домены."},
 verify="curl -sS -v -o /dev/null {origin}/",
 links=[link("OWASP: TLS",OWASP+"Transport_Layer_Security_Cheat_Sheet.html")],
 category="tls",patterns=[r"tls:\s*cert",r"cert_trust_wildcard",r"wildcard cert"],types=["certificate-info"])

add("breath_unused","","",[],{}) 
add("breach","Отключить сжатие для секретных ответов",
 "Сжатие ответов, содержащих одновременно секретные и управляемые пользователем данные, в отдельных случаях может раскрыть секрет.",
 ["Не сжимайте конфиденциальные ответы, в которых секреты смешиваются с пользовательскими данными.",
  "Используйте CSRF-защиту и не возвращайте лишние секреты в страницах."],
 {"nginx":"location / {\n    gzip off;\n    proxy_pass http://127.0.0.1:8000;\n}",
  "apache":"SetEnvIf Request_URI \"^/account\" no-gzip=1\n# Для чувствительных ответов отключите сжатие на исходном сервере.",
  "caddy":"# Удалите или ограничьте директиву encode для секретных маршрутов.",
  "cloudflare":"# Cloudflare сжимает ответы на своей стороне.\n# Для конфиденциальных ответов измените Settings → Compression,\n# либо отключите сжатие правилом Compression Rules.",
  "django":"# Не сжимайте страницы с секретными данными.\nresponse['Cache-Control'] = 'no-store'"},
 links=[link("OWASP: TLS",OWASP+"Transport_Layer_Security_Cheat_Sheet.html")],
 category="tls",patterns=[r"\bbreach\b"],types=["breach"])
del KB["breath_unused"]

add("forward_secrecy","Проверить параметры обмена ключами TLS",
 "Параметры обмена ключами определяют, насколько хорошо защищены предыдущие соединения при компрометации ключа сервера.",
 ["Используйте TLS 1.3 и современные группы обмена ключами, например X25519 и P-256.",
  "Если сканер только перечислил поддерживаемую современную кривую, изменения могут не потребоваться."],
 TLS_SNIPPETS | {"nginx":TLS_SNIPPETS["nginx"]+"\nssl_ecdh_curve X25519:prime256v1;"},
 verify="curl -sS -v -o /dev/null {origin}/",
 links=[link("OWASP: TLS",OWASP+"Transport_Layer_Security_Cheat_Sheet.html")],
 category="tls",patterns=[r"fs_ecdhe",r"forward secrecy",r"dh_groups",r"tls_extensions"],types=["forward-secrecy"])

add("file_access","Проверить доступ к файлам и пути приложения",
 "Недостаточная проверка путей может позволить пользователю прочитать файлы, которые не должны быть ему доступны.",
 ["Не используйте пользовательские пути напрямую для открытия файлов.",
  "Сопоставляйте идентификаторы с разрешённым набором файлов.",
  "Запускайте приложение с минимальными правами доступа к файловой системе."],
 {"fastapi":"from pathlib import Path\n\nallowed = {'guide': Path('/srv/docs/guide.txt')}\nif name not in allowed:\n    raise HTTPException(status_code=404)\ncontent = allowed[name].read_text()",
  "django":"# Выдавайте только объекты, доступные текущему пользователю.\nfrom django.http import FileResponse\nfrom django.shortcuts import get_object_or_404\n\ndoc = get_object_or_404(Document, pk=doc_id, owner=request.user)\nreturn FileResponse(doc.file.open('rb'))"},
 links=[link("OWASP: Authorization",OWASP+"Authorization_Cheat_Sheet.html")],
 category="web",patterns=[r"path traversal",r"local file inclusion",r"remote file inclusion",r"\blfi\b"],types=["file-access"])

add("ssrf","Ограничить исходящие запросы приложения",
 "Приложение, которое загружает произвольные адреса, может обратиться к внутренней сети или служебным сервисам.",
 ["Разрешайте только необходимые протоколы и адреса назначения.",
  "Блокируйте локальные, частные и служебные IP-адреса, в том числе после перенаправлений.",
  "Ограничьте исходящие соединения сервера межсетевым экраном."],
 {"fastapi":"from urllib.parse import urlsplit\n\ndef allowed_url(url: str) -> str:\n    parsed = urlsplit(url)\n    if parsed.scheme != 'https' or parsed.hostname not in {'api.example.com'}:\n        raise ValueError('Адрес не разрешён')\n    return url\n\n# Дополнительно проверяйте DNS и отключите автоматические перенаправления."},
 links=[link("OWASP: SSRF Prevention",OWASP+"Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html")],
 category="web",patterns=[r"\bssrf\b",r"server.side request"],types=["ssrf"])

GENERIC = {}
def fallback(category,title,why,steps,links=None):
 GENERIC[category]={"id":"generic-"+category,"title":title,"category":category,"why":why,
  "steps":steps,"snippets":{
   "nginx":"# Проверьте конфигурацию перед применением:\nnginx -t\nsystemctl reload nginx",
   "apache":"apachectl configtest\nsystemctl reload apache2",
   "caddy":"caddy validate --config /etc/caddy/Caddyfile\nsystemctl reload caddy",
   "cloudflare":"Проверьте соответствующие настройки домена в Cloudflare.\nSecurity → Events и правила WAF помогут оценить происходящее.",
   "django":"python manage.py check --deploy"},
  "verify":"curl -sS -D - -o /dev/null {url}",
  "links":links or [link("OWASP Top 10","https://owasp.org/Top10/")],
  "generic":True,"_patterns":[],"_templates":[],"_types":[],"_tools":[]}

fallback("general","Проверить и устранить находку",
 "Находка указывает на настройку или поведение сайта, которые стоит проверить.",
 ["Сопоставьте находку с настройками и кодом своего сайта.",
  "Устраните подтверждённую проблему: обновите компонент, закройте лишний доступ или исправьте код.",
  "Проверьте работу сайта и запустите повторное сканирование."])
fallback("headers","Проверить защитные заголовки",
 "Неправильные HTTP-заголовки могут ослабить защиту браузера.",
 ["Проверьте заголовки ответа сервера.","Настройте недостающую защиту на веб-сервере или в приложении.","Повторите проверку."],[link(*OWASP_HEADERS)])
fallback("tls","Проверить настройки TLS",
 "Ошибки настройки TLS могут снизить защищённость соединения.",
 ["Проверьте сертификат и цепочку доверия.","Оставьте TLS 1.2 и TLS 1.3.","Повторите проверку соединения."],
 [link("OWASP: TLS",OWASP+"Transport_Layer_Security_Cheat_Sheet.html")])
fallback("web","Проверить безопасность приложения",
 "Ошибка в обработке запросов может привести к утечке данных или несанкционированным действиям.",
 ["Проверьте указанный маршрут и права доступа.","Проверяйте входные данные и безопасно обрабатывайте вывод.","Добавьте тест и повторите сканирование."])
fallback("exposure","Закрыть лишний доступ",
 "Публичный ресурс может раскрывать больше сведений, чем необходимо.",
 ["Определите, должен ли ресурс быть публичным.","Закройте ненужный доступ и замените раскрытые секреты.","Повторите проверку."])
fallback("network","Проверить сетевой доступ",
 "Лишние сетевые службы увеличивают поверхность атаки.",
 ["Проверьте, какие службы доступны из сети.","Закройте ненужные службы и обновите оставшиеся."])

# Explicit identifiers take precedence over textual matching.
PRIORITY=[
 "clickjacking","xfo","secrets","git","env","backups","directory","phpinfo","admin",
 "xss","sqli","cmdi","security_txt","hsts","csp","nosniff","referrer","permissions",
 "cors","cookies","certificate","breach","caa","cert_info","forward_secrecy","tls_weak",
 "proxy_ports","outdated","waf","waf_present","subdomains","ports","banner","https",
 "file_access","ssrf","robots","inventory","discovery",
]
for k in KB:
 if k not in PRIORITY: PRIORITY.append(k)

TOOL_CATEGORY={
 "headers":"headers","testssl":"tls","sslyze":"tls","nmap":"network","nmap_deep":"network",
 "subfinder":"network","wafw00f":"network","paths":"exposure","ffuf":"exposure",
 "nuclei":"web","nuclei_basic":"web","nuclei_deep":"web","nikto":"web","zap":"web","cors":"web",
}


def _metadata(f: dict) -> tuple[str,str]:
 check=str(f.get("check_id") or f.get("check") or "")
 template=str(f.get("template_id") or f.get("template-id") or "")
 evidence=f.get("evidence") or ""
 if not template and str(f.get("tool") or "").startswith("nuclei") and isinstance(evidence,str):
  try:
   data=json.loads(evidence)
   if isinstance(data,dict):
    template=str(data.get("template-id") or "")
  except (ValueError,TypeError):
   pass
 kind=str(f.get("type") or f.get("finding_type") or "")
 return (template or check).lower(),kind.lower()


def _safe_urls(f: dict) -> dict:
 raw=str(f.get("url") or "")
 try:
  p=urlsplit(raw)
  if p.scheme not in ("http","https") or not p.hostname:
   raise ValueError()
  host=p.hostname
  if ":" in host: host="["+host+"]"
  netloc=host+(f":{p.port}" if p.port else "")
  origin=urlunsplit((p.scheme,netloc,"","",""))
  url=urlunsplit((p.scheme,netloc,p.path or "/",p.query,""))
 except ValueError:
  host="example.com";origin="https://example.com";url=origin+"/"
 return {"url":shlex.quote(url),"origin":origin,"host":host}


def get_remediation(f: dict) -> dict:
 title=str(f.get("title") or "").lower()
 tool=str(f.get("tool") or "").lower()
 ident,kind=_metadata(f)
 entry=None

 # Stable explicit identifiers.
 for candidate in (kind,ident):
  if candidate:
   entry=next((e for e in KB.values() if candidate in e["_types"]),None)
   if entry: break
 if entry is None and ident:
  for key in PRIORITY:
   e=KB[key]
   if any(ident.startswith(prefix) for prefix in e["_templates"]):
    # Generic nuclei security-header template needs title/evidence details.
    entry=e;break

 # Inventory pages may mention arbitrary words in their own page title.
 if entry is None and tool in ("httpx","whatweb") and re.search(r"^http ответ|технологии сайта",title):
  entry=KB["inventory"]
 if entry is None and tool=="nmap" and "результат портов ненадёжен" in title:
  entry=KB["proxy_ports"]

 if entry is None:
  text=title
  if ident.startswith("http-missing-security-header"):
   text += " " + str(f.get("evidence") or "").lower() + " " + str(f.get("description") or "").lower()
  for key in PRIORITY:
   e=KB[key]
   if any(re.search(p,text,re.I) for p in e["_patterns"]):
    entry=e;break

 if entry is None and ident:
  normalized=ident.replace("_","-").replace("-"," ")
  for key in PRIORITY:
   e=KB[key]
   if any(re.search(p,normalized,re.I) for p in e["_patterns"]):
    entry=e;break

 if entry is None:
  entry=next((e for e in KB.values() if tool in e["_tools"]),None)
 if entry is None:
  entry=GENERIC[TOOL_CATEGORY.get(tool,"general")]

 original=f.get("remediation")
 if isinstance(original,dict):
  original=original.get("original","")
 values=_safe_urls(f)
 verify=entry["verify"]
 for name,value in values.items():
  verify=verify.replace("{"+name+"}",value)
 labels={
  "nginx":"nginx","apache":"Apache (.htaccess)","caddy":"Caddy","cloudflare":"Cloudflare",
  "express":"Express","fastapi":"FastAPI","django":"Django","app":"Приложение / сервер",
 }
 result={k:v for k,v in entry.items() if not k.startswith("_")}
 result["steps"]=list(entry["steps"])
 result["snippets"]=[{"platform":k,"label":labels.get(k,k),"code":v} for k,v in entry["snippets"].items()]
 result["links"]=[dict(x) for x in entry["links"]]
 result["verify"]=verify
 result["original"]=str(original or "")
 return result


def enrich_finding(f: dict) -> dict:
 return {**f,"remediation":get_remediation(f)}


# Уточнения примеров конфигурации.
KB['cookies']['snippets']['nginx'] = "proxy_cookie_flags sessionid secure httponly samesite=lax;\n# Замените sessionid на имя своей сессионной cookie (nginx 1.19.3+)."
KB['cookies']['snippets']['apache'] = "# Задайте атрибуты cookie в приложении.\n# Если приложение ещё не добавляет эти атрибуты:\nHeader always edit Set-Cookie ^(.*)$ \"$1; Secure; HttpOnly; SameSite=Lax\""
KB['security_txt']['snippets']['fastapi'] = """from fastapi.responses import PlainTextResponse

@app.get('/.well-known/security.txt', response_class=PlainTextResponse)
def security_txt():
    return chr(10).join([
        'Contact: mailto:security@example.com',
        'Expires: 2027-12-31T23:59:59Z',
        '',
    ])"""
KB['security_txt']['snippets']['express'] = """app.get('/.well-known/security.txt', (req, res) => {
  res.type('text/plain').send([
    'Contact: mailto:security@example.com',
    'Expires: 2027-12-31T23:59:59Z',
    '',
  ].join(String.fromCharCode(10)));
});"""
KB['security_txt']['snippets']['django'] = """from django.http import HttpResponse

def security_txt(request):
    return HttpResponse(
        chr(10).join([
            'Contact: mailto:security@example.com',
            'Expires: 2027-12-31T23:59:59Z',
            '',
        ]),
        content_type='text/plain',
    )
"""
