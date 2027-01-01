import json
import base64
import random
import hashlib
from urllib.parse import urlparse, parse_qs, quote, unquote


def safe_b64_decode(data_str: str) -> str:
    """رمزگشایی ایمن Base64 (حتی اگر padding یا کاراکترهای URL-safe داشته باشد)"""
    if not data_str:
        return ""
    clean = data_str.strip().replace(" ", "").replace("\n", "").replace("\r", "")
    # تبدیل Base64 نوع URL-safe به استاندارد
    clean = clean.replace("-", "+").replace("_", "/")
    pad = len(clean) % 4
    if pad:
        clean += "=" * (4 - pad)
    try:
        return base64.b64decode(clean).decode("utf-8", errors="ignore")
    except Exception:
        return ""


def country_code_to_emoji(country_code: str) -> str:
    """تبدیل کد دوحرفی کشور (مثلاً DE) به ایموجی پرچم (🇩🇪)"""
    if not country_code or len(country_code) != 2 or country_code == "XX":
        return "🌐"
    code = country_code.upper()
    try:
        return chr(127397 + ord(code[0])) + chr(127397 + ord(code[1]))
    except Exception:
        return "🌐"


def generate_hex_id(length: int = 6) -> str:
    """تولید شناسه کوتاه رندوم برای انتهای اسم کانفیگ"""
    return "".join(random.choice("0123456789ABCDEF") for _ in range(length))


def rebrand_config(raw_link: str, country_code: str, latency_ms: int | None = None) -> str:
    """
    تغییر نام کانفیگ با برند شخصی شما.
    🔧 برای تغییر قالب اسم کانفیگ‌ها، فقط متغیر custom_name زیر را ویرایش کنید.
    """
    try:
        raw_link = raw_link.strip()
        if not raw_link:
            return ""

        c_code = country_code.upper() if (country_code and len(country_code) == 2) else "XX"
        flag = country_code_to_emoji(c_code)
        hex_id = generate_hex_id(4)
        ping_str = f" ⚡{latency_ms}ms" if latency_ms else ""

        # 🔧 قالب نام‌گذاری کانفیگ‌ها (قابل تغییر به دلخواه شما)
        custom_name = f"{flag} {c_code}{ping_str} | @mmkeshavarzz | {hex_id}"

        if raw_link.startswith("vmess://"):
            decoded_json = safe_b64_decode(raw_link[8:])
            if not decoded_json:
                return raw_link
            data = json.loads(decoded_json)
            data["ps"] = custom_name
            encoded = base64.b64encode(json.dumps(data, ensure_ascii=False).encode("utf-8")).decode("utf-8")
            return f"vmess://{encoded}"

        if raw_link.startswith(("vless://", "trojan://", "ss://")):
            base_part = raw_link.split("#")[0]
            return f"{base_part}#{quote(custom_name)}"

        return raw_link
    except Exception:
        return raw_link


def _make_fingerprint(proto: str, host: str, port: int, cred: str, net: str, path: str, sni: str) -> str:
    """ساخت اثر انگشت یکتا برای حذف تکراری‌های هوشمند (حتی اگر ترتیب پارامترها یا اسم فرق کند)"""
    key = f"{proto}|{host.lower()}|{port}|{cred}|{net}|{path}|{sni.lower()}"
    return hashlib.sha1(key.encode("utf-8")).hexdigest()


def parse_config_schema(raw_link: str) -> dict | None:
    """
    استخراج کامل تمام فیلدهای مورد نیاز Xray-Core از لینک‌های vless, vmess, trojan, ss.
    خروجی یک دیکشنری استاندارد با کلیدهای یکسان (از جمله network) است.
    """
    if not raw_link or not isinstance(raw_link, str):
        return None

    raw_link = raw_link.strip()
    clean_link = raw_link.split("#")[0].strip()

    try:
        # 1️⃣ پارس کردن VLESS و TROJAN
        if clean_link.startswith(("vless://", "trojan://")):
            parsed = urlparse(clean_link)
            if not parsed.hostname:
                return None

            proto = parsed.scheme.lower()
            host = parsed.hostname.strip("[]")
            port = parsed.port or 443
            cred = unquote(parsed.username or "")
            if not cred:
                return None

            q = parse_qs(parsed.query)
            security = q.get("security", ["none"])[0].lower()
            if security not in ("tls", "reality"):
                security = "tls" if proto == "trojan" else "none"

            network = q.get("type", ["tcp"])[0].lower()
            sni = q.get("sni", [q.get("peer", [host])[0]])[0]
            path = unquote(q.get("path", ["/"])[0])
            host_header = q.get("host", [""])[0]

            return {
                "protocol": proto,
                "host": host,
                "port": int(port),
                "uuid": cred if proto == "vless" else "",
                "password": cred if proto == "trojan" else "",
                "method": "",
                "tls": security,
                "network": network,  # ✅ نام کلید استاندارد و هماهنگ با healthcheck
                "sni": sni,
                "path": path,
                "host_header": host_header,
                "encryption": q.get("encryption", ["none"])[0],
                "flow": q.get("flow", [""])[0],
                "pbk": q.get("pbk", [""])[0],
                "sid": q.get("sid", [""])[0],
                "spx": unquote(q.get("spx", ["/"])[0]),
                "fp": q.get("fp", ["chrome"])[0],
                "service_name": unquote(q.get("serviceName", [""])[0]),
                "fingerprint": _make_fingerprint(proto, host, port, cred, network, path, sni),
                "raw": raw_link,
            }

        # 2️⃣ پارس کردن VMESS (رمزگشایی Base64 JSON)
        if clean_link.startswith("vmess://"):
            decoded = safe_b64_decode(clean_link[8:])
            if not decoded:
                return None
            info = json.loads(decoded)
            host = str(info.get("add", "")).strip()
            uid = str(info.get("id", "")).strip()
            if not host or not uid:
                return None

            port = int(info.get("port", 443))
            tls = "tls" if str(info.get("tls", "")).lower() == "tls" else "none"
            network = str(info.get("net", "tcp")).lower()
            sni = str(info.get("sni") or info.get("host") or host).strip()
            path = str(info.get("path") or "/")
            host_header = str(info.get("host") or "")

            return {
                "protocol": "vmess",
                "host": host,
                "port": port,
                "uuid": uid,
                "password": "",
                "method": "",
                "tls": tls,
                "network": network,
                "sni": sni,
                "path": path,
                "host_header": host_header,
                "encryption": str(info.get("scy", "auto")),
                "flow": "",
                "pbk": "",
                "sid": "",
                "spx": "/",
                "fp": str(info.get("fp", "chrome")),
                "service_name": path if network == "grpc" else "",
                "fingerprint": _make_fingerprint("vmess", host, port, uid, network, path, sni),
                "raw": raw_link,
            }

        # 3️⃣ پارس کردن SHADOWSOCKS (هر دو فرمت SIP002 و قدیمی)
        if clean_link.startswith("ss://"):
            body = clean_link[5:]
            # جدا کردن احتمالی query (مثل plugin)
            body = body.split("?")[0]
            if "@" in body:
                userinfo, server = body.rsplit("@", 1)
                if ":" not in userinfo:
                    userinfo = safe_b64_decode(userinfo)
            else:
                decoded = safe_b64_decode(body)
                if "@" not in decoded:
                    return None
                userinfo, server = decoded.rsplit("@", 1)

            if ":" not in userinfo or ":" not in server:
                return None

            method, password = userinfo.split(":", 1)
            host, port_str = server.rsplit(":", 1)
            host = host.strip("[]")
            port = int(port_str)

            return {
                "protocol": "ss",
                "host": host,
                "port": port,
                "uuid": "",
                "password": password,
                "method": method,
                "tls": "none",
                "network": "tcp",
                "sni": "",
                "path": "/",
                "host_header": "",
                "encryption": "",
                "flow": "",
                "pbk": "",
                "sid": "",
                "spx": "/",
                "fp": "",
                "service_name": "",
                "fingerprint": _make_fingerprint("ss", host, port, f"{method}:{password}", "tcp", "/", ""),
                "raw": raw_link,
            }
    except Exception:
        return None

    return None
