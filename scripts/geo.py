import time
import requests
from transform import rebrand_config


def attach_country_codes(nodes: list[dict]):
    """تشخیص کشور سرورها با رعایت محدودیت درخواست ip-api و نام‌گذاری برند شما"""
    if not nodes:
        return

    unique_hosts = list({node["host"] for node in nodes if node.get("host")})
    host_to_country = {}

    for batch_num, i in enumerate(range(0, len(unique_hosts), 100)):
        # رعایت Rate Limit رایگان ip-api (حداکثر ۱۵ درخواست در دقیقه)
        if batch_num > 0 and batch_num % 12 == 0:
            time.sleep(5)

        batch = unique_hosts[i:i + 100]
        try:
            r = requests.post("http://ip-api.com/batch?fields=status,query,countryCode", json=batch, timeout=8)
            if r.status_code == 200:
                for row in r.json():
                    if row.get("status") == "success":
                        host_to_country[row.get("query")] = row.get("countryCode", "XX")
        except Exception:
            pass

    for node in nodes:
        # ✅ دیگر به اجبار همه‌چیز را US نمی‌زند؛ نامشخص‌ها XX می‌شوند
        c_code = host_to_country.get(node.get("host"), "XX")
        node["country"] = c_code
        node["raw"] = rebrand_config(node.get("raw", ""), c_code, node.get("latency"))
