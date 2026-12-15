"""Ánh xạ loại tấn công -> kỹ thuật MITRE ATT&CK (Enterprise).

Chỉ gồm 7 loại tấn công mà bộ rule hiện có phát hiện. Muốn thêm loại mới: thêm
Technique (nếu cần) và một dòng vào ATTACK_TECHNIQUES.

Kỹ thuật đầu tiên trong mỗi tuple là kỹ thuật chính.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class Technique:
    id: str
    name: str
    tactic: str
    tactic_id: str
    parent_id: Optional[str] = None
    parent_name: Optional[str] = None

    @property
    def url(self) -> str:
        return "https://attack.mitre.org/techniques/" + self.id.replace(".", "/") + "/"

    def to_dict(self) -> dict:
        return {
            "id": self.id, "name": self.name,
            "tactic": self.tactic, "tactic_id": self.tactic_id,
            "parent_id": self.parent_id, "parent_name": self.parent_name,
            "url": self.url,
        }


# --- Credential Access ---
PASSWORD_GUESSING = Technique(
    "T1110.001", "Password Guessing", "Credential Access", "TA0006",
    "T1110", "Brute Force")

# --- Impact ---
DIRECT_NETWORK_FLOOD = Technique(
    "T1498.001", "Direct Network Flood", "Impact", "TA0040",
    "T1498", "Network Denial of Service")
OS_EXHAUSTION_FLOOD = Technique(
    "T1499.001", "OS Exhaustion Flood", "Impact", "TA0040",
    "T1499", "Endpoint Denial of Service")
SERVICE_EXHAUSTION_FLOOD = Technique(
    "T1499.002", "Service Exhaustion Flood", "Impact", "TA0040",
    "T1499", "Endpoint Denial of Service")

ATTACK_TECHNIQUES: dict[str, tuple[Technique, ...]] = {
    "ftp_bruteforce": (PASSWORD_GUESSING,),
    "ssh_bruteforce": (PASSWORD_GUESSING,),
    "smb_bruteforce": (PASSWORD_GUESSING,),
    # HTTP flood: ví dụ chính của Service Exhaustion Flood
    "http_dos": (SERVICE_EXHAUSTION_FLOOD,),
    # ICMP/UDP flood: Direct Network Flood (stateless, thường dùng nhất)
    "icmp_dos": (DIRECT_NETWORK_FLOOD,),
    "udp_dos": (DIRECT_NETWORK_FLOOD,),
    # TCP PSH-ACK flood: là TCP flood (T1498.001) và cũng làm cạn bảng trạng thái TCP của
    # OS như ACK flood (T1499.001). Chọn kỹ thuật nào làm chính tuỳ cách bạn đo tác động.
    "tcp_pshack_dos": (DIRECT_NETWORK_FLOOD, OS_EXHAUSTION_FLOOD),
}


def mitre_for(attack_id: Optional[str]) -> list[dict]:
    return [t.to_dict() for t in ATTACK_TECHNIQUES.get(attack_id or "", ())]