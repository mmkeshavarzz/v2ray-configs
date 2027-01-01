from __future__ import annotations

import http.client
import json
import os
import re
import socket
import ssl
import statistics
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from typing import NamedTuple

# ==============================================================================
# 🔧 تنظیمات اصلی فیلتر و تست واقعی (هر زمان خواستی سخت‌گیری رو عوض کنی اینجاست)
# ==============================================================================
MAX_ACCEPTABLE_TCP_LATENCY = 0.8   # حداکثر زمان اتصال TCP اولیه (ثانیه)
ROUNDS = 3                         # تعداد راندهای تست واقعی با Xray (مثل 0xRadikal)
REQUEST_TIMEOUT = 5.0              # تایم‌اوت هر درخواست HTTP از طریق پروکسی (ثانیه)
BATCH_SIZE = 80                    # تعداد کانفیگ همزمان در هر اجرای Xray
PROBE_WORKERS = 32                 # تعداد تردهای همزمان برای ارسال درخواست
STARTUP_TIMEOUT = 15.0
SHUTDOWN_TIMEOUT = 5.0
PAUSE_BETWEEN_ROUNDS = 2.0

IRAN_FILTERED_KEYWORDS = (
    "google", "youtube", "instagram", "facebook", "twitter", "x.com",
    "telegram", "whatsapp", "tiktok", "netflix", "workers.dev", "pages.dev",
)
TRASH_SNI_HOSTS = {"127.0.0.1", "localhost", "example.com", "test.com", "1.1.1.1", "8.8.8.8"}
BLOCKED_IP_PREFIXES = ("127.", "10.", "192.168.", "0.", "169.254.", "255.", "224.", "100.64.")
VALID_IRAN_PORTS = {443, 8443, 2053, 2083, 2087, 2096, 80, 8080, 8880, 2052, 2082, 2086, 2095}

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"


class TestEndpoint(NamedTuple):
    host: str
    path: str
    statuses: tuple[int, ...]


TEST_ENDPOINTS: tuple[TestEndpoint, ...] = (
    TestEndpoint("cp.cloudflare.com", "/generate_204", (204,)),
    TestEndpoint("www.gstatic.com", "/generate_204", (204,)),
    TestEndpoint("captive.apple.com", "/hotspot-detect.html", (200,)),
)


def is_blocked_in_iran(sni: str, host: str) -> bool:
    """بررسی اینکه آیا SNI یا دامنه در لیست مسدودی‌ها یا دامنه‌های زباله است"""
    target = (sni or host or "").lower().strip()
    if not target or target in TRASH_SNI_HOSTS:
        return True
    if any(kw in target for kw in IRAN_FILTERED_KEYWORDS):
        return True
    # اگر به جای دامنه فقط IP خام به عنوان SNI گذاشته شده باشد
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", target):
        return True
    return False


def evaluate_node_vitality(config: dict) -> dict | None:
    """
    مرحله ۱ (پیش‌فیلتر سریع): بررسی پورت، SNI، ریزالو DNS و اتصال TCP/TLS.
    هدف: حذف زباله‌ها قبل از ارسال به Xray-Core تا سرعت پایپ‌لاین بالا بماند.
    """
    if not config:
        return None

    host = config.get("host", "").strip()
    port = int(config.get("port", 443))
    sni = config.get("sni", "").strip()
    tls = config.get("tls", "none").lower()
    protocol = config.get("protocol", "").lower()
    net = config.get("network", "tcp").lower()  # ✅ باگ قبلی رفع شد

    if port not in VALID_IRAN_PORTS:
        return None

    if tls in ("tls", "reality") or net in ("ws", "grpc"):
        if is_blocked_in_iran(sni, host):
            return None

    # بررسی کلید عمومی Reality
    if tls == "reality" and len(config.get("pbk", "")) < 35:
        return None

    # ریزالو DNS و حذف آی‌پی‌های لوکال/خصوصی
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        if not infos:
            return None
        ip = infos[0][4][0]
        if any(ip.startswith(prefix) for prefix in BLOCKED_IP_PREFIXES):
            return None
    except Exception:
        return None

    # تست اتصال سریع TCP
    sock = None
    try:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(MAX_ACCEPTABLE_TCP_LATENCY)
        t0 = time.perf_counter()
        sock.connect((ip, port))
        latency = round((time.perf_counter() - t0) * 1000, 2)
    except Exception:
        if sock:
            sock.close()
        return None

    # تست Handshake برای TLS معمولی
    if tls == "tls" and protocol != "trojan":
        try:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            sock.settimeout(0.8)
            with ctx.wrap_socket(sock, server_hostname=(sni or host)) as ss:
                if not ss.cipher():
                    return None
        except Exception:
            return None
        finally:
            try:
                sock.close()
            except Exception:
                pass
    else:
        try:
            sock.close()
        except Exception:
            pass

    config["tcp_latency"] = latency

    # امتیازدهی اولیه برای انتخاب بهترین کاندیداها جهت ورود به تست Xray
    score = latency
    if tls == "reality":
        score -= 300
    elif net == "ws" and tls == "tls":
        score -= 100
    elif protocol == "vless":
        score -= 50
    elif protocol == "vmess":
        score += 150

    config["score"] = score
    return config


def _node_to_outbound(node: dict, tag: str) -> dict:
    """تبدیل دیکشنری استاندارد transform.py به Outbound واقعی Xray-Core"""
    proto = node["protocol"].lower()
    # هسته Xray پروتکل ss را با نام کامل shadowsocks می‌شناسد
    xray_proto = "shadowsocks" if proto == "ss" else proto

    host = node["host"]
    port = int(node["port"])
    net = node.get("network", "tcp")
    security = node.get("tls", "none")

    outbound: dict = {
        "tag": tag,
        "protocol": xray_proto,
        "settings": {},
        "streamSettings": {
            "network": net,
            "security": security if security in ("tls", "reality") else "none",
        },
    }

    if xray_proto == "vless":
        user = {"id": node["uuid"], "encryption": node.get("encryption") or "none"}
        if node.get("flow"):
            user["flow"] = node["flow"]
        outbound["settings"] = {"vnext": [{"address": host, "port": port, "users": [user]}]}
    elif xray_proto == "vmess":
        outbound["settings"] = {
            "vnext": [{
                "address": host,
                "port": port,
                "users": [{"id": node["uuid"], "alterId": 0, "security": node.get("encryption") or "auto"}],
            }]
        }
    elif xray_proto == "trojan":
        outbound["settings"] = {"servers": [{"address": host, "port": port, "password": node["password"]}]}
    elif xray_proto == "shadowsocks":
        outbound["settings"] = {
            "servers": [{
                "address": host,
                "port": port,
                "method": node["method"],
                "password": node["password"],
            }]
        }

    stream = outbound["streamSettings"]
    if security == "tls":
        stream["tlsSettings"] = {"serverName": node.get("sni") or host, "allowInsecure": True}
    elif security == "reality":
        stream["realitySettings"] = {
            "serverName": node.get("sni") or host,
            "publicKey": node.get("pbk", ""),
            "shortId": node.get("sid", ""),
            "spiderX": node.get("spx", "/"),
            "fingerprint": node.get("fp") or "chrome",
        }

    if net == "ws":
        stream["wsSettings"] = {
            "path": node.get("path", "/"),
            "headers": {"Host": node.get("host_header") or node.get("sni") or host},
        }
    elif net == "grpc":
        stream["grpcSettings"] = {"serviceName": node.get("service_name", ""), "multiMode": True}

    return outbound


def _build_config(batch: list[dict], ports: list[int]) -> dict:
    inbounds, outbounds, rules = [], [{"tag": "block", "protocol": "blackhole"}], []
    for i, node in enumerate(batch):
        in_tag, out_tag = f"in-{i}", f"out-{i}"
        inbounds.append({"tag": in_tag, "listen": "127.0.0.1", "port": ports[i], "protocol": "http", "settings": {}})
        outbounds.append(_node_to_outbound(node, out_tag))
        rules.append({"type": "field", "inboundTag": [in_tag], "outboundTag": out_tag})
    rules.append({"type": "field", "network": "tcp,udp", "outboundTag": "block"})
    return {"log": {"loglevel": "error"}, "inbounds": inbounds, "outbounds": outbounds, "routing": {"rules": rules}}


def _reserve_ports(count: int) -> list[int]:
    holders = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            holders.append(s)
        return [s.getsockname()[1] for s in holders]
    finally:
        for s in holders:
            s.close()


def _config_accepted(xray: str, config: dict, directory: str) -> bool:
    path = os.path.join(directory, "validate.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(config, f)
    try:
        res = subprocess.run([xray, "run", "-test", "-c", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
        return res.returncode == 0
    except Exception:
        return False
    finally:
        if os.path.exists(path):
            os.remove(path)


# 🔧 شمارنده برای چاپ فقط ۳ خطای اول Xray (تا لاگ گیت‌هاب شلوغ نشود)
# اگر خواستی خطاهای بیشتری ببینی عدد 3 را بزرگ‌تر کن
_XRAY_DEBUG_LIMIT = 3
_xray_debug_printed = 0


def _build_config(batch: list[dict], ports: list[int]) -> dict:
    # ✅ اضافه کردن "settings": {} به blackhole برای سازگاری با نسخه‌های جدید Xray
    inbounds, outbounds, rules = [], [{"tag": "block", "protocol": "blackhole", "settings": {}}], []
    for i, node in enumerate(batch):
        in_tag, out_tag = f"in-{i}", f"out-{i}"
        inbounds.append({"tag": in_tag, "listen": "127.0.0.1", "port": ports[i], "protocol": "http", "settings": {}})
        outbounds.append(_node_to_outbound(node, out_tag))
        rules.append({"type": "field", "inboundTag": [in_tag], "outboundTag": out_tag})
    rules.append({"type": "field", "network": "tcp,udp", "outboundTag": "block"})
    return {"log": {"loglevel": "error"}, "inbounds": inbounds, "outbounds": outbounds, "routing": {"rules": rules}}


def _reserve_ports(count: int) -> list[int]:
    holders = []
    try:
        for _ in range(count):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind(("127.0.0.1", 0))
            holders.append(s)
        return [s.getsockname()[1] for s in holders]
    finally:
        for s in holders:
            s.close()


def _config_accepted(xray: str, config: dict, directory: str) -> bool:
    global _xray_debug_printed
    path = os.path.join(directory, "validate.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(config, f)
    try:
        # ✅ به جای DEVNULL، خروجی خطا را می‌گیریم تا بفهمیم Xray به چه چیزی گیر می‌دهد
        res = subprocess.run(
            [xray, "run", "-test", "-c", path],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if res.returncode == 0:
            return True

        # چاپ ۳ خطای اولِ Xray برای دیباگ سریع
        if _xray_debug_printed < _XRAY_DEBUG_LIMIT:
            _xray_debug_printed += 1
            err_text = (res.stderr or res.stdout or "No output").strip()
            print(f"❌ [Xray Reject #{_xray_debug_printed}] code={res.returncode} | {err_text[:400]}")
        return False
    except Exception as e:
        if _xray_debug_printed < _XRAY_DEBUG_LIMIT:
            _xray_debug_printed += 1
            print(f"💥 [Xray Exec Error #{_xray_debug_printed}] {type(e).__name__}: {e}")
        return False
    finally:
        if os.path.exists(path):
            os.remove(path)


def validate_nodes(xray: str, nodes: list[dict], directory: str) -> tuple[list[dict], list[dict]]:
    """جدا کردن کانفیگ‌هایی که سینتکسشان مورد تایید Xray است با جستجوی دودویی سریع"""
    global _xray_debug_printed

    def recurse(group: list[dict]) -> tuple[list[dict], list[dict]]:
        global _xray_debug_printed
        if not group:
            return [], []
        try:
            cfg = _build_config(group, list(range(21080, 21080 + len(group))))
            if _config_accepted(xray, cfg, directory):
                return group, []
        except Exception as e:
            # ✅ دیگر خطای پایتون را بی‌صدا قورت نمی‌دهیم
            if _xray_debug_printed < _XRAY_DEBUG_LIMIT:
                _xray_debug_printed += 1
                print(f"💥 [Build Config Error #{_xray_debug_printed}] {type(e).__name__}: {e}")
        if len(group) == 1:
            return [], group
        mid = len(group) // 2
        l_ok, l_bad = recurse(group[:mid])
        r_ok, r_bad = recurse(group[mid:])
        return l_ok + r_ok, l_bad + r_bad

    accepted, rejected = [], []
    for start in range(0, len(nodes), BATCH_SIZE):
        ok, bad = recurse(nodes[start:start + BATCH_SIZE])
        accepted.extend(ok)
        rejected.extend(bad)
    return accepted, rejected


def _probe(port: int, endpoint: TestEndpoint) -> tuple[bool, float]:
    """ارسال درخواست واقعی HTTPS از طریق پروکسی محلی Xray"""
    t0 = time.monotonic()
    conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=REQUEST_TIMEOUT)
    try:
        conn.set_tunnel(endpoint.host, 443)
        conn.request("GET", endpoint.path, headers={"User-Agent": USER_AGENT, "Connection": "close"})
        resp = conn.getresponse()
        resp.read()
        return resp.status in endpoint.statuses, (time.monotonic() - t0) * 1000.0
    except Exception:
        return False, (time.monotonic() - t0) * 1000.0
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _run_batch(xray: str, batch: list[dict], directory: str, label: str, endpoint: TestEndpoint) -> dict[int, float]:
    ports = _reserve_ports(len(batch))
    cfg_path = os.path.join(directory, f"{label}.json")
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(_build_config(batch, ports), f)

    proc = subprocess.Popen([xray, "run", "-c", cfg_path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        # صبر تا Xray پورت‌ها را باز کند
        deadline = time.monotonic() + STARTUP_TIMEOUT
        for p in (ports[0], ports[-1]):
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    return {}
                try:
                    with socket.create_connection(("127.0.0.1", p), timeout=0.3):
                        break
                except OSError:
                    time.sleep(0.05)

        with ThreadPoolExecutor(max_workers=PROBE_WORKERS) as pool:
            results = list(pool.map(lambda i: _probe(ports[i], endpoint), range(len(batch))))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=SHUTDOWN_TIMEOUT)
        except subprocess.TimeoutExpired:
            proc.kill()

    return {i: lat for i, (ok, lat) in enumerate(results) if ok}


def check(xray: str, nodes: list[dict], stats: dict | None = None, rounds: int = ROUNDS) -> list[dict]:
    """
    مرحله ۲ (تست واقعی Xray-Core):
    فقط کانفیگ‌هایی برگردانده می‌شوند که در تمام راندها ترافیک واقعی عبور دهند!
    """
    counts = stats if stats is not None else {}
    if not nodes:
        counts["healthy"] = 0
        return []

    with tempfile.TemporaryDirectory(prefix="xray-check-") as directory:
        accepted, rejected = validate_nodes(xray, nodes, directory)
        counts["validated"] = len(accepted)
        counts["rejected_by_xray"] = len(rejected)
        print(f"🔎 Xray syntax check: {len(accepted)} valid, {len(rejected)} rejected")
        if not accepted:
            counts["healthy"] = 0
            return []

        latencies: dict[int, list[float]] = {i: [] for i in range(len(accepted))}
        survivors = set(range(len(accepted)))

        for r in range(1, rounds + 1):
            endpoint = TEST_ENDPOINTS[(r - 1) % len(TEST_ENDPOINTS)]
            passed = set()
            # فقط نودهایی که هنوز زنده هستند را در راندهای بعدی تست می‌کنیم (افزایش شدید سرعت!)
            active_indices = sorted(survivors)
            for start in range(0, len(active_indices), BATCH_SIZE):
                chunk_idx = active_indices[start:start + BATCH_SIZE]
                batch = [accepted[i] for i in chunk_idx]
                res = _run_batch(xray, batch, directory, f"r{r}-b{start}", endpoint)
                for offset, lat in res.items():
                    real_idx = chunk_idx[offset]
                    passed.add(real_idx)
                    latencies[real_idx].append(lat)

            survivors &= passed
            counts[f"round_{r}_passed"] = len(survivors)
            print(f"   ✅ Round {r}/{rounds} ({endpoint.host}): {len(survivors)} nodes survived")
            if not survivors:
                break
            if r < rounds:
                time.sleep(PAUSE_BETWEEN_ROUNDS)

    counts["healthy"] = len(survivors)

    # رتبه‌بندی نهایی بر اساس میانه پینگ واقعی + امتیاز پروتکل
    def final_score(idx: int) -> float:
        med = statistics.median(latencies[idx])
        item = accepted[idx]
        s = med
        if item.get("tls") == "reality":
            s -= 300
        elif item.get("protocol") == "vless":
            s -= 50
        elif item.get("protocol") == "vmess":
            s += 150
        return s

    ordered = sorted(survivors, key=final_score)
    result = []
    for idx in ordered:
        node = accepted[idx]
        node["latency"] = round(statistics.median(latencies[idx]))
        node["score"] = round(final_score(idx), 2)
        result.append(node)
    return result
