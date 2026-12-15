import ipaddress
import json
import socket
import ssl
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urljoin, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener


HOST = "127.0.0.1"
PORT = 8080
MAX_BODY = 2 * 1024 * 1024
AUDIT_FILE = Path(__file__).with_name("scanner_audit.jsonl")


def public_url_target(raw_url):
    parsed = urlparse(raw_url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("يجب إدخال رابط يبدأ بـ http:// أو https://")
    if parsed.username or parsed.password:
        raise ValueError("لا تقبل الروابط التي تحتوي بيانات اعتماد")
    if parsed.port is not None and parsed.port not in (80, 443):
        # A dashboard should stay conservative: most passive scans need only standard web ports.
        raise ValueError("فحص المنافذ غير القياسية غير مدعوم في هذا الوضع")

    host = parsed.hostname.rstrip(".")
    try:
        addresses = {item[4][0] for item in socket.getaddrinfo(host, None)}
    except socket.gaierror as exc:
        raise ValueError(f"تعذر حل اسم النطاق: {exc}") from exc

    for address in addresses:
        ip = ipaddress.ip_address(address)
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            raise ValueError("لا يُسمح بفحص عناوين الشبكات المحلية أو الخاصة أو الحلقة الداخلية")

    if not addresses:
        raise ValueError("تعذر تحديد عنوان IP للنطاق")
    return parsed, host


def redirect_ok(next_url, original_host):
    parsed = urlparse(next_url)
    if parsed.scheme not in ("http", "https") or parsed.hostname != original_host:
        raise ValueError("تم رفض إعادة توجيه خارج النطاق الأصلي")
    public_url_target(next_url)
    return next_url


def safe_fetch(raw_url):
    parsed, host = public_url_target(raw_url)
    current = parsed.geturl()
    class SafeRedirectHandler(HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            next_url = urljoin(req.full_url, newurl)
            return super().redirect_request(
                req,
                fp,
                code,
                msg,
                headers,
                redirect_ok(next_url, host),
            )

    opener = build_opener(SafeRedirectHandler())
    request = Request(
        current,
        headers={
            "User-Agent": "Authorized-ChatIraq-Passive-Scanner/1.0",
            "Accept": "text/html,application/xhtml+xml",
        },
        method="GET",
    )
    try:
        with opener.open(request, timeout=10) as response:
            status = response.status
            headers = {key.lower(): value for key, value in response.headers.items()}
            content_type = headers.get("content-type", "").lower()
            if "text/html" not in content_type and "application/xhtml+xml" not in content_type:
                raise ValueError("الهدف ليس صفحة HTML؛ الفحص السلمي يدعم صفحات الويب HTML فقط")

            body = response.read(MAX_BODY + 1)
            if len(body) > MAX_BODY:
                raise ValueError("حجم الصفحة أكبر من الحد المسموح للفحص (2 ميجابايت)")

            final_url = response.geturl()
            charset = "utf-8"
            if "charset=" in content_type:
                charset = content_type.split("charset=", 1)[1].strip().split(";", 1)[0] or charset
            text = body.decode(charset, errors="replace")
            return status, headers, final_url, text
    except ssl.SSLCertVerificationError as exc:
        raise ValueError(f"فشل التحقق من شهادة TLS: {exc}") from exc
    except Exception as exc:
        if isinstance(exc, ValueError):
            raise
        raise ValueError(f"تعذر الوصول إلى الموقع: {exc}") from exc


def extract_tag(html, pattern):
    import re
    match = re.search(pattern, html, re.IGNORECASE | re.DOTALL)
    return re.sub(r"\s+", " ", match.group(1).strip())[:300] if match else ""


def header_result(headers, name, recommendation):
    value = headers.get(name)
    return {"name": name, "present": bool(value), "value": value[:300] if value else None, "recommendation": recommendation}


def analyze(raw_url, consent):
    if consent is not True:
        raise ValueError("يجب تأكيد الملكية أو وجود إذن مكتوب قبل الفحص")

    status, headers, final_url, html = safe_fetch(raw_url)
    title = extract_tag(html, r"<title[^>]*>(.*?)</title>")
    description = extract_tag(html, r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']*)')

    checks = [
        header_result(headers, "strict-transport-security", "فعّل HSTS على الخادم HTTPS بعد التأكد من جاهزية النطاقات الفرعية."),
        header_result(headers, "content-security-policy", "أضف سياسة CSP مقيدة تمنع الموارد غير الموثوقة."),
        header_result(headers, "x-frame-options", "عيّن X-Frame-Options أو frame-ancestors في CSP لمنع الإطار غير المصرح."),
        header_result(headers, "x-content-type-options", "أضف X-Content-Type-Options: nosniff."),
        header_result(headers, "referrer-policy", "اختر سياسة Referrer-Policy مناسبة للخصوصية."),
        header_result(headers, "permissions-policy", "قصر صلاحيات المتصفح غير المطلوبة."),
    ]

    technologies = []
    combined = "\n".join([str(v) for v in headers.values()] + [html[:100000]])
    signatures = {
        "WordPress": ("wp-content", "/wp-includes"),
        "React": ("reactroot", "__next_data__", "data-reactroot"),
        "Next.js": ("/_next/", "__next_data__"),
        "Cloudflare": ("cloudflare",),
        "Bootstrap": ("bootstrap",),
    }
    lower = combined.lower()
    for name, needles in signatures.items():
        if any(needle.lower() in lower for needle in needles):
            technologies.append(name)

    return {
        "target": raw_url,
        "final_url": final_url,
        "http_status": status,
        "title": title,
        "description": description,
        "tls": urlparse(final_url).scheme == "https",
        "headers": checks,
        "technologies": sorted(set(technologies)),
        "scanned_at": datetime.now(timezone.utc).isoformat(),
    }


class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, payload):
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if urlparse(self.path).path == "/":
            data = (Path(__file__).with_name("scanner.html")).read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        if urlparse(self.path).path == "/health":
            self.send_json(200, {"ok": True})
            return
        self.send_json(404, {"error": "المسار غير موجود"})

    def do_POST(self):
        if urlparse(self.path).path != "/api/scan":
            self.send_json(404, {"error": "المسار غير موجود"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length > 10000:
                raise ValueError("الطلب كبير جدًا")
            payload = json.loads(self.rfile.read(length).decode("utf-8"))
            result = analyze(payload.get("url", ""), payload.get("authorized") is True)
            with AUDIT_FILE.open("a", encoding="utf-8") as audit:
                audit.write(json.dumps({
                    "time": datetime.now(timezone.utc).isoformat(),
                    "target": result["target"],
                    "status": "completed",
                }, ensure_ascii=False) + "\n")
            self.send_json(200, {"ok": True, "report": result})
        except json.JSONDecodeError:
            self.send_json(400, {"ok": False, "error": "بيانات الطلب غير صالحة"})
        except Exception as exc:
            self.send_json(400, {"ok": False, "error": str(exc)})

    def log_message(self, format, *args):
        print("%s - %s" % (self.address_string(), format % args))


if __name__ == "__main__":
    print(f"Passive scanner: http://{HOST}:{PORT}")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
