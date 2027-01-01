import time
import requests
from concurrent.futures import ThreadPoolExecutor
from transform import safe_b64_decode

# 🔧 لیست منابع جمع‌آوری کانفیگ (هر لینک جدیدی خواستی اینجا اضافه کن)
UPSTREAM_GITHUB_SUBS = [
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/top100.txt",
    "https://raw.githubusercontent.com/0xRadikal/Free-v2ray-Configs/main/verified/configs.txt",
    "https://raw.githubusercontent.com/patterniha/Free-Configs/main/configs.txt",
    "https://raw.githubusercontent.com/itsyebekhe/PSG/main/subscriptions/xray/mix",
    "https://raw.githubusercontent.com/Delta-Kronecker/V2ray-Config/main/config/all_configs.txt",
    "https://raw.githubusercontent.com/mahsanet/MahsaFreeConfig/main/mtn/sub_1.txt",
    "https://raw.githubusercontent.com/iampedii/whitedns-sub/main/base64.txt",
    "https://raw.githubusercontent.com/4n0nymou3/multi-proxy-config-fetcher/main/configs/proxy_configs_tested.txt",
    "https://raw.githubusercontent.com/roosterkid/openproxylist/main/V2RAY_RAW.txt",
    "https://raw.githubusercontent.com/iampedii/whitedns-sub/main/cloudflare-base64.txt",
    "https://raw.githubusercontent.com/arshiacomplus/v2rayExtractor/main/mix/sub.html",
    "https://raw.githubusercontent.com/zieng2/wl/main/vless_universal.txt",
    "https://raw.githubusercontent.com/v2FreeHub/v2hub-configs/main/Sub-AutoUpdate",
    "https://raw.githubusercontent.com/Mahdi0024/ProxyCollector/master/sub/proxies.txt",
    "https://raw.githubusercontent.com/barry-far/V2ray-config/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt",
    "https://raw.githubusercontent.com/ebrasha/free-v2ray-public-list/main/V2Ray-Config-By-EbraSha-All-Type.txt",
    "https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/all_sub.txt",
    "https://raw.githubusercontent.com/SoliSpirit/v2ray-configs/main/all_configs.txt",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/reality",
    "https://raw.githubusercontent.com/soroushmirzaei/telegram-configs-collector/main/protocols/vless",
]

# پروتکل‌هایی که هسته Xray ما پشتیبانی و تست می‌کند
TARGET_PROTOCOLS = ("vless://", "vmess://", "trojan://", "ss://")


def fetch_single_sub(url: str) -> tuple[list[str], dict]:
    """دریافت کانفیگ‌ها از یک منبع + ثبت آمار سلامت آن منبع"""
    configs = []
    started = time.perf_counter()
    # ✅ باگ قبلی رفع شد: User-Agent کامل نوشته شد
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36"
    }
    status_info = {"url": url, "ok": False, "status_code": 0, "count": 0, "ms": 0}

    try:
        resp = requests.get(url, headers=headers, timeout=12)
        status_info["status_code"] = resp.status_code
        if resp.status_code == 200 and resp.text.strip():
            content = resp.text.strip()
            # اگر محتوا Base64 بود، اول دیکدش کن
            if not any(p in content[:200].lower() for p in TARGET_PROTOCOLS):
                decoded = safe_b64_decode(content)
                if any(p in decoded[:200].lower() for p in TARGET_PROTOCOLS):
                    content = decoded

            for line in content.splitlines():
                line = line.strip()
                if line.startswith(TARGET_PROTOCOLS):
                    configs.append(line)

            status_info["ok"] = len(configs) > 0
            status_info["count"] = len(configs)
    except Exception:
        pass

    status_info["ms"] = round((time.perf_counter() - started) * 1000)
    return configs, status_info


def harvest_raw_configs_from_sources() -> tuple[list[str], list[dict]]:
    """دریافت موازی تمام منابع و برگرداندن لیست خام + گزارش سلامت منابع"""
    all_raw = []
    source_health = []
    print(f"📡 Harvesting from {len(UPSTREAM_GITHUB_SUBS)} upstream providers...")

    with ThreadPoolExecutor(max_workers=20) as executor:
        for configs, info in executor.map(fetch_single_sub, UPSTREAM_GITHUB_SUBS):
            all_raw.extend(configs)
            source_health.append(info)

    # حذف تکراری سریع اولیه (حذف تکراری عمیق‌تر در transform.py انجام می‌شود)
    seen = set()
    deduped = []
    for c in all_raw:
        core = c.split("#")[0].strip()
        if core and core not in seen:
            seen.add(core)
            deduped.append(c)

    alive_sources = sum(1 for s in source_health if s["ok"])
    print(f"✅ Alive sources: {alive_sources}/{len(source_health)} | Unique raw configs: {len(deduped)}")
    return deduped, source_health
