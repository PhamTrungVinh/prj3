"""Chấm điểm severity cho incident (0-100), kèm danh sách yếu tố để giải thích.

Đây là quy ước của dự án (như SEVERITY_BY_PRIORITY trong rule_catalog), không phải chuẩn
nào cả: chỉnh các hằng số bên dưới cho khớp với cách bạn đánh giá rủi ro.

    điểm = nền (theo loại tấn công, hoặc theo priority nếu chưa phân loại được)
         + điều chỉnh theo priority của rule  (chỉ khi đã biết loại)
         + khối lượng alert   (log10, tối đa +20)
         + tốc độ alert       (+5 / +10, chỉ khi đủ nhiều alert)
         + số giai đoạn của chuỗi (+10 mỗi giai đoạn thêm, tối đa +20)
         + số victim          (+5 / +10)
Lưu ý: số alert phản ánh ngưỡng của rule (vd. detection_filter), không phải số gói tin.
"""
from __future__ import annotations

import math
from typing import Optional

from correlation.time_window import parse_event_time

# Điểm nền theo loại tấn công
BASE_SCORE: dict[str, int] = {
    "ftp_bruteforce": 35,
    "ssh_bruteforce": 40,
    "smb_bruteforce": 45,      # SMB brute force mở đường tới chia sẻ file / di chuyển ngang
    "icmp_dos": 35,
    "udp_dos": 45,
    "http_dos": 50,
    "tcp_pshack_dos": 55,
}

# Nền theo priority khi chưa phân loại được loại tấn công (1 = cao nhất)
PRIORITY_BASE = {1: 70, 2: 50, 3: 30}
DEFAULT_BASE = 20

# Điều chỉnh theo priority của rule khi đã biết loại tấn công
PRIORITY_ADJUST = {1: 10, 2: 0, 3: -5, 4: -10}

VOLUME_MAX = 20
RATE_MIN_EVENTS = 10           # dưới mức này không tính điểm tốc độ
RATE_TIERS = ((5.0, 10), (1.0, 5))      # (alert/giây tối thiểu, điểm)
CHAIN_STAGE_POINTS = 10
CHAIN_MAX = 20
VICTIM_TIERS = ((10, 10), (3, 5))       # (số victim tối thiểu, điểm)

LEVELS = ((80, "critical"), (60, "high"), (40, "medium"), (20, "low"))
DEFAULT_LEVEL = "informational"


def level_for(score: float) -> str:
    for threshold, name in LEVELS:
        if score >= threshold:
            return name
    return DEFAULT_LEVEL


def score_incident(incident: dict, attack_id: Optional[str]) -> dict:
    """Trả về {"score": int, "level": str, "factors": [{name, points, detail}]}."""
    factors: list[dict] = []

    def add(name: str, points: float, detail: str) -> None:
        if points:
            factors.append({"name": name, "points": round(points, 1), "detail": detail})

    priority = incident.get("priority")
    if attack_id in BASE_SCORE:
        add("base", BASE_SCORE[attack_id], f"loại tấn công {attack_id}")
        if priority is not None:
            add("priority", PRIORITY_ADJUST.get(priority, 0), f"priority của rule = {priority}")
    else:
        base = PRIORITY_BASE.get(priority, DEFAULT_BASE) if priority is not None else DEFAULT_BASE
        add("base", base, f"chưa phân loại, theo priority = {priority}")

    count = int(incident.get("event_count", 0))
    if count > 1:
        add("volume", min(VOLUME_MAX, 8 * math.log10(count)), f"{count} alert")

    try:
        duration = parse_event_time(incident["end"])[0] - parse_event_time(incident["start"])[0]
    except (KeyError, ValueError, TypeError):
        duration = 0.0
    if count >= RATE_MIN_EVENTS:
        rate = count / max(duration, 1.0)
        for min_rate, points in RATE_TIERS:
            if rate >= min_rate:
                add("rate", points, f"{rate:.1f} alert/giây")
                break

    if incident.get("kind") == "chain":
        extra = max(len(incident.get("stages", [])) - 1, 0)
        add("chain", min(CHAIN_MAX, CHAIN_STAGE_POINTS * extra), f"chuỗi {extra + 1} giai đoạn")

    victims = len(incident.get("victims", []))
    for min_victims, points in VICTIM_TIERS:
        if victims >= min_victims:
            add("victims", points, f"{victims} victim")
            break

    score = max(0, min(100, round(sum(f["points"] for f in factors))))
    return {"score": score, "level": level_for(score), "factors": factors}