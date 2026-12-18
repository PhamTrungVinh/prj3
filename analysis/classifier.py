"""Phân loại một incident vào một trong các loại tấn công mà bộ rule có.

Hai lớp, theo thứ tự:
  1. signature : mỗi signature trong top_signatures bỏ phiếu cho một loại tấn công, trọng số = số alert -> độ tin cậy cao
  2. protocol/port: dự phòng khi msg không chứa từ khoá -> độ tin cậy thấp hơn

Lớp 2 dựa trên giả định "bộ rule chỉ có đúng các loại tấn công này", nên mọi alert
ICMP/UDP là flood, mọi alert TCP tới cổng 21/22/445 là brute force. Giả định này không
phân biệt được HTTP flood với TCP PSH-ACK flood cùng nhắm cổng web, vì vậy với hai loại
đó nên đặt từ khoá rõ ràng trong msg của rule (xem SIGNATURE_PATTERNS).
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class AttackType:
    id: str
    name: str
    family: str          # "brute_force" | "dos"
    proto: str


ATTACK_TYPES: dict[str, AttackType] = {a.id: a for a in (
    AttackType("ftp_bruteforce", "FTP brute force", "brute_force", "ftp"),
    AttackType("ssh_bruteforce", "SSH brute force", "brute_force", "ssh"),
    AttackType("smb_bruteforce", "SMB brute force", "brute_force", "smb"),
    AttackType("http_dos", "HTTP DoS", "dos", "http"),
    AttackType("icmp_dos", "ICMP flood", "dos", "icmp"),
    AttackType("udp_dos", "UDP flood", "dos", "udp"),
    AttackType("tcp_pshack_dos", "TCP PSH-ACK flood", "dos", "tcp"),
)}

# Thứ tự quan trọng: mẫu cụ thể trước (PSH-ACK trước HTTP vì msg có thể nhắc cả hai).
# Chỉnh các mẫu này cho khớp với msg thật trong file .rules của bạn.
SIGNATURE_PATTERNS: tuple[tuple[str, re.Pattern], ...] = tuple(
    (aid, re.compile(rx, re.IGNORECASE)) for aid, rx in (
        ("tcp_pshack_dos", r"psh[\s_+&\-/]*ack|pshack"),
        ("icmp_dos", r"\bicmp\b|\bping\b"),
        ("udp_dos", r"\budp\b"),
        ("http_dos", r"\bhttp\b|slowloris|slowhttp"),
        ("ssh_bruteforce", r"\bssh\b"),
        ("ftp_bruteforce", r"\bftp\b"),
        ("smb_bruteforce", r"\bsmb\d*\b|ntlmssp|microsoft-ds|netbios"),
    )
)

# Dự phòng theo cổng đích (phía server)
BRUTE_PORTS = {21: "ftp_bruteforce", 22: "ssh_bruteforce",
               139: "smb_bruteforce", 445: "smb_bruteforce"}
HTTP_PORTS = {80, 443, 8000, 8008, 8080, 8443, 8888}


@dataclass
class Classification:
    attack_type: Optional[AttackType]
    method: str          # "signature" | "protocol_port" | "none"
    confidence: str      # "high" | "medium" | "low" | "none"


def _text(incident: dict) -> str:
    parts = [incident.get("name") or ""]
    parts += [sig for sig, _ in incident.get("top_signatures", [])]
    parts += [s.get("category_name") or "" for s in incident.get("stages", [])]
    return " ".join(parts)


def _by_protocol_port(protocols: set[str], ports: set[int]) -> Optional[tuple[str, str]]:
    """Trả về (attack_id, confidence) hoặc None."""
    if any(p.startswith("ICMP") for p in protocols):
        return "icmp_dos", "medium"
    if "UDP" in protocols:
        return "udp_dos", "medium"
    if "TCP" in protocols:
        brute = {BRUTE_PORTS[p] for p in ports if p in BRUTE_PORTS}
        web = bool(ports & HTTP_PORTS)
        if len(brute) == 1 and not web:
            return next(iter(brute)), "medium"
        if web and not brute:
            return "http_dos", "low"       # có thể thực ra là PSH-ACK flood vào cổng web
    return None


def _match_signature(sig: str) -> Optional[str]:
    """Trả về attack_id đầu tiên khớp với một signature (thứ tự SIGNATURE_PATTERNS)."""
    for attack_id, rx in SIGNATURE_PATTERNS:
        if rx.search(sig):
            return attack_id
    return None


def classify(incident: dict) -> Classification:
    # Lớp 1: mỗi signature bỏ phiếu cho loại tấn công của nó, trọng số = số alert.
    votes: Counter = Counter()
    for sig, n in incident.get("top_signatures", []):
        attack_id = _match_signature(sig)
        if attack_id:
            votes[attack_id] += n

    if votes:
        attack_id, top = votes.most_common(1)[0]
        share = top / sum(votes.values())
        return Classification(ATTACK_TYPES[attack_id], "signature",
                              "high" if share >= 0.8 else "medium")

    # Lớp 2: dự phòng theo protocol/port như cũ
    fallback = _by_protocol_port(
        {str(p).upper() for p in incident.get("protocols", [])},
        set(incident.get("victim_ports", [])),
    )
    if fallback:
        attack_id, confidence = fallback
        return Classification(ATTACK_TYPES[attack_id], "protocol_port", confidence)

    return Classification(None, "none", "none")