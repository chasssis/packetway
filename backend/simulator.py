"""Realistic simulated traffic for when live capture isn't available.

Produces the same packet schema as the live path, with believable IPs, ports,
sizes and timing (including bursty clusters and occasional packet loss), so the
highway is alive even without root/admin or scapy.
"""
from __future__ import annotations

import asyncio
import random
import re

# (vehicle, relative weight) — roughly what a busy desktop's mix looks like.
_MIX = [
    ("coupe", 28), ("convoy", 16), ("bike", 13), ("taxi", 12),
    ("scooter", 8), ("police", 5), ("wedge", 4), ("pickup", 4),
    ("towtruck", 4), ("semi", 3),
]
_KEYS = [v for v, _ in _MIX]
_WEIGHTS = [w for _, w in _MIX]

_DOMAINS = ["github.com", "google.com", "cloudflare.com", "wikipedia.org",
            "memphis.edu", "discord.com", "cdn.jsdelivr.net", "s3.amazonaws.com",
            "outlook.office365.com", "api.openai.com"]


def _lan():
    return f"192.168.1.{random.randint(2, 254)}"


# The frontend infers direction from address scope, so a "public" host must
# never land in a private, loopback or link-local block.
_PRIVATE = re.compile(r"^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)")


def _pub():
    while True:
        ip = f"{random.randint(13, 210)}.{random.randint(0, 255)}." \
             f"{random.randint(0, 255)}.{random.randint(1, 254)}"
        if not _PRIVATE.match(ip):
            return ip


def _eph():
    return random.randint(49152, 65535)


def _ttl():
    return max(2, random.choice([64, 64, 128, 255]) - random.randint(0, 16))


def _make(vehicle: str, finalize) -> str:
    local, remote = _lan(), _pub()
    p = {
        "protocol": "TCP", "type": "TCP", "vehicle": vehicle,
        "src_ip": local, "dst_ip": remote, "sport": _eph(), "dport": 443,
        "ttl": _ttl(), "flags": "PA", "fragmented": False, "lost": False,
        "latency_ms": round(random.uniform(4, 40), 1), "size": 600, "info": "",
    }

    if vehicle == "coupe":
        https = random.random() < 0.7
        p["dport"] = 443 if https else 80
        p["type"] = "HTTPS" if https else "HTTP"
        p["size"] = random.randint(400, 1460)
        p["info"] = f"{p['type']} {local}:{p['sport']} -> {remote}:{p['dport']}"

    elif vehicle == "convoy":
        p["size"] = random.randint(900, 1460)
        p["info"] = f"TCP data {local} -> {remote}:{p['dport']}"

    elif vehicle == "bike":
        p.update(protocol="UDP", type="UDP", flags=None)
        p["dport"] = random.choice([3478, 51820, 27015, _eph()])
        p["size"] = random.randint(120, 900)
        p["latency_ms"] = round(random.uniform(2, 60), 1)
        p["lost"] = random.random() < 0.06
        p["info"] = f"UDP {local}:{p['sport']} -> {remote}:{p['dport']}"

    elif vehicle == "taxi":
        p.update(protocol="UDP", type="DNS", flags=None, dport=53)
        p["dst_ip"] = random.choice(["192.168.1.1", "8.8.8.8", "1.1.1.1"])
        p["size"] = random.randint(60, 180)
        p["latency_ms"] = round(random.uniform(3, 22), 1)
        p["info"] = f"DNS A? {random.choice(_DOMAINS)}"

    elif vehicle == "scooter":
        p.update(protocol="ARP", type="ARP", flags=None,
                 sport=None, dport=None, ttl=None)
        p["dst_ip"] = f"192.168.1.{random.randint(2, 254)}"
        p["size"] = random.choice([42, 60])
        p["latency_ms"] = round(random.uniform(0.2, 2.0), 1)
        p["info"] = f"who-has {p['dst_ip']} tell {local}"

    elif vehicle == "police":
        p["flags"] = "S"
        p["dport"] = random.choice([22, 23, 80, 139, 445, 3389, 8080,
                                    random.randint(1, 1024)])
        p["size"] = random.choice([44, 60])
        p["ttl"] = random.choice([64, 128])
        p["info"] = f"SYN -> {remote}:{p['dport']}"

    elif vehicle == "wedge":
        p.update(protocol="ICMP", type="ICMP", flags=None, sport=None, dport=None)
        p["dst_ip"] = random.choice([remote, "8.8.8.8", "1.1.1.1"])
        p["size"] = random.choice([64, 84, 98])
        p["latency_ms"] = round(random.uniform(5, 120), 1)
        p["lost"] = random.random() < 0.05
        p["info"] = f"echo request -> {p['dst_ip']}"

    elif vehicle == "pickup":
        p["fragmented"] = True
        p["size"] = random.randint(1200, 1500)
        p["lost"] = random.random() < 0.18
        p["info"] = f"frag {local} -> {remote} (offset {random.randint(1, 8) * 185})"

    elif vehicle == "towtruck":
        p["size"] = random.randint(500, 1200)
        p["info"] = f"retransmit seq {random.randint(1000, 9000)} {remote} -> {local}"

    elif vehicle == "semi":
        p["size"] = random.randint(1_100_000, 4_500_000)
        p["ttl"] = random.choice([54, 118])
        p["latency_ms"] = round(random.uniform(8, 30), 1)
        mb = p["size"] / 1_000_000
        p["info"] = f"TCP stream {mb:.1f}MB {remote} -> {local}"

    # Most data traffic is a download (server -> you); flip those to inbound so the
    # HUD's in/out split looks like a real host. ARP/DNS/ICMP/SYN keep their sense.
    if vehicle in ("coupe", "convoy", "semi", "bike", "towtruck") and random.random() < 0.65:
        p["src_ip"], p["dst_ip"] = p["dst_ip"], p["src_ip"]
        p["sport"], p["dport"] = p["dport"], p["sport"]

    return finalize(p)


async def run(queue: "asyncio.Queue", finalize, rate: float = 8.0, gate=None):
    """Emit packets at ~`rate`/sec with occasional bursts, forever.

    ``gate`` is an optional predicate; when it returns False the simulator keeps
    its timing but stops emitting — used to hand the highway over to a PCAP
    replay without tearing down the ambient loop.
    """
    while True:
        vehicle = random.choices(_KEYS, weights=_WEIGHTS, k=1)[0]
        msg = _make(vehicle, finalize)
        if gate is None or gate():
            try:
                queue.put_nowait(msg)
            except asyncio.QueueFull:
                try:  # drop oldest to keep the stream live
                    queue.get_nowait()
                    queue.put_nowait(msg)
                except Exception:
                    pass

        if random.random() < 0.12:
            await asyncio.sleep(random.uniform(0.02, 0.08))  # burst cluster
        else:
            await asyncio.sleep(max(0.03, random.expovariate(rate)))
