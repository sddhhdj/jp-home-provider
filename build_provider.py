#!/usr/bin/env python3
"""Daily JP residential exit provider for Clash/Mihomo.

Filters volunteer JP gateways whose ASN is in nanoip-org/residential-asn-dataset
JP list, seen within the last 48 hours, and writes a proxy-provider YAML.
"""
import base64, datetime, json, re, urllib.request

POOL = "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/pool/servers.json"
CONFIG_BASE = "https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/"
ALLOW = {"AS2516": "KDDI", "AS9605": "NTTDocomo", "AS17676": "SoftBank",
         "AS2527": "Sony", "AS138384": "Rakuten", "AS18126": "Chubu", "AS55900": "GLBB"}
MAX_AGE_HOURS = 48
MAX_EXITS = 40

def get(url, data=None, headers=None):
    h = {"User-Agent": "Mozilla/5.0"}
    if headers: h.update(headers)
    req = urllib.request.Request(url, data=data, headers=h)
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()

def main():
    doc = json.loads(get(POOL))
    cutoff = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=MAX_AGE_HOURS)
    seen = {}
    for s in doc["servers"]:
        if str(s.get("country_code", "")).upper() != "JP": continue
        if s.get("probe_reason") != "tcp": continue
        if (s.get("vpn_probe") or {}).get("status") != "verified": continue
        if s["ip"].startswith("219.100.37."): continue
        try:
            last = datetime.datetime.fromisoformat(s["last_seen_at"].replace("Z", "+00:00"))
        except Exception:
            continue
        if last < cutoff: continue
        if s["ip"] not in seen: seen[s["ip"]] = s
    ips = list(seen)
    found = []
    for i in range(0, len(ips), 100):
        batch = ips[i:i + 100]
        res = json.loads(get("http://ip-api.com/batch?fields=query,countryCode,as",
                             data=json.dumps(batch).encode(),
                             headers={"Content-Type": "application/json"}))
        for r in res:
            asn = (r.get("as") or "").split(" ")[0]
            if asn in ALLOW and r.get("countryCode") == "JP":
                s = seen[r["query"]]
                found.append((s["last_seen_at"], r["query"], asn, s))
    found.sort(reverse=True)
    found = found[:MAX_EXITS]
    lines = ["proxies:"]
    for i, (_, ip, asn, s) in enumerate(found, 1):
        cfg = json.loads(get(CONFIG_BASE + s["config"]["path"]))
        text = base64.b64decode(cfg["openvpn_config_base64"]).decode("utf-8", "ignore")
        def block(tag):
            m = re.search(rf"<{tag}>\s*(.*?)\s*</{tag}>", text, re.S)
            return m.group(1).strip() if m else ""
        def opt(name):
            m = re.search(rf"^{name}\s+(.+)$", text, re.M)
            return m.group(1).strip() if m else ""
        port = (s.get("probe_targets") or [{}])[0].get("port")
        cipher = opt("cipher") or "AES-128-CBC"
        lines += [
            f'  - name: "JP-家宽-{ALLOW[asn]}-{i}"',
            "    type: openvpn",
            f"    server: {ip}",
            f"    port: {port}",
            "    proto: tcp",
            f"    cipher: {cipher}",
            f"    data-ciphers: [{cipher}]",
            f"    auth: {opt('auth') or 'SHA1'}",
            "    udp: true",
            "    handshake-timeout: 20",
            '    dialer-proxy: "机场中转"',
        ]
        for field, tag in [("ca", "ca"), ("cert", "cert"), ("key", "key")]:
            lines.append(f"    {field}: |")
            lines += ["      " + ln for ln in block(tag).splitlines()]
    with open("jp-exits.yaml", "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"wrote {len(found)} exits")

if __name__ == "__main__":
    main()
