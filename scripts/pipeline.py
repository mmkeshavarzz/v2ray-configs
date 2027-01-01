import os
import json
import base64
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed

from sources import harvest_raw_configs_from_sources
from transform import parse_config_schema
from geo import attach_country_codes
from healthcheck import evaluate_node_vitality, check as xray_real_check
from notify import send_telegram_alert

# 🔧 تنظیمات کلیدی پایپ‌لاین (هر وقت خواستی تغییر بدی اینجاست)
WORKER_THREADS = 80
MAX_XRAY_CANDIDATES = 500   # حداکثر تعداد نود سریع که وارد تست سنگین Xray می‌شوند (برای سرعت بالای GitHub Actions)
TARGET_ELITE_COUNT = 100    # تعداد کانفیگ در فایل top100.txt
XRAY_BIN = os.getenv("XRAY_BIN", "xray")


def write_b64(filename: str, items: list[dict]):
    content = "\n".join(x["raw"] for x in items)
    with open(filename, "w", encoding="utf-8") as f:
        f.write(base64.b64encode(content.encode("utf-8")).decode("utf-8"))


def main():
    print("=" * 65)
    print("🚀 ANTI-ZOMBIE ENGINE v2: Real Xray 3-Round Verification")
    print("=" * 65)

    # ۱. جمع‌آوری از منابع + آمار سلامت منابع
    raw_candidates, source_health = harvest_raw_configs_from_sources()

    # ۲. پارسینگ و حذف تکراری هوشمند بر اساس اثر انگشت فنی (Fingerprint)
    parsed_map = {}
    for raw in raw_candidates:
        p = parse_config_schema(raw)
        if p and p["fingerprint"] not in parsed_map:
            parsed_map[p["fingerprint"]] = p
    parsed_list = list(parsed_map.values())
    print(f"⚙️ Unique parsed schemas (Smart Dedup): {len(parsed_list)}")

    # ۳. پیش‌فیلتر سریع TCP/TLS
    tcp_alive = []
    with ThreadPoolExecutor(max_workers=WORKER_THREADS) as executor:
        futures = [executor.submit(evaluate_node_vitality, item) for item in parsed_list]
        for f in as_completed(futures):
            res = f.result()
            if res:
                tcp_alive.append(res)

    print(f"🛡️ Survived Fast TCP/TLS Pre-filter: {len(tcp_alive)}")
    if not tcp_alive:
        print("⚠️ No nodes survived pre-filter.")
        return

    # انتخاب بهترین کاندیداها برای ارسال به تست واقعی Xray
    tcp_alive.sort(key=lambda x: x["score"])
    candidates_for_xray = tcp_alive[:MAX_XRAY_CANDIDATES]
    print(f"🧪 Sending top {len(candidates_for_xray)} candidates to REAL Xray-Core 3-round test...")

    # ۴. 🥊 تست واقعی ۳ راندی با هسته Xray-Core!
    xray_stats = {}
    verified_nodes = xray_real_check(XRAY_BIN, candidates_for_xray, stats=xray_stats, rounds=3)
    print(f"🏆 REAL Working Nodes (Passed 3/3 Xray rounds): {len(verified_nodes)}")

    if not verified_nodes:
        print("⚠️ Warning: No nodes passed real Xray verification. Keeping previous files untouched.")
        return

    # ۵. تشخیص کشور و ریبرندینگ با پینگ واقعی
    print("💅 Attaching country codes and rebranding...")
    attach_country_codes(verified_nodes)

    verified_top100 = verified_nodes[:TARGET_ELITE_COUNT]

    # ۶. ذخیره فایل‌های خروجی
    write_b64("top100.txt", verified_top100)
    write_b64("top10.txt", verified_top100[:10])
    write_b64("sub.txt", verified_nodes)

    os.makedirs("protocols", exist_ok=True)
    os.makedirs("countries", exist_ok=True)

    protocols_dict = {"vless": [], "vmess": [], "trojan": [], "ss": []}
    countries_dict = {}

    for node in verified_nodes:
        proto = node.get("protocol", "vless")
        if proto in protocols_dict:
            protocols_dict[proto].append(node)

        c = node.get("country", "XX")
        countries_dict.setdefault(c, []).append(node)

    for proto_name, items in protocols_dict.items():
        if items:
            write_b64(f"protocols/{proto_name}.txt", items)

    for c_code, items in countries_dict.items():
        if items:
            write_b64(f"countries/{c_code}.txt", items)

    # ۷. 📊 تولید فایل‌های داشبورد زنده (فاز ۳: index.json و health.json)
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    index_data = {
        "updated_at": now_iso,
        "total_raw": len(raw_candidates),
        "unique_parsed": len(parsed_list),
        "tcp_alive": len(tcp_alive),
        "verified_working": len(verified_nodes),
        "top100_count": len(verified_top100),
        "protocols": {k: len(v) for k, v in protocols_dict.items()},
        "countries": {k: len(v) for k, v in sorted(countries_dict.items(), key=lambda x: -len(x[1]))[:15]},
        "xray_stats": xray_stats,
    }
    with open("index.json", "w", encoding="utf-8") as f:
        json.dump(index_data, f, ensure_ascii=False, indent=2)

    health_data = {
        "updated_at": now_iso,
        "alive_sources": sum(1 for s in source_health if s["ok"]),
        "total_sources": len(source_health),
        "sources": source_health,
    }
    with open("health.json", "w", encoding="utf-8") as f:
        json.dump(health_data, f, ensure_ascii=False, indent=2)

    # ۸. ارسال گزارش به تلگرام
    send_telegram_alert(len(raw_candidates), len(tcp_alive), len(verified_nodes))
    print("🏁 Done! Real working configs + index.json + health.json generated.")


if __name__ == "__main__":
    main()
