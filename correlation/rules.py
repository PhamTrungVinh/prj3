"""Bước 2 của correlation: rule nối các nhóm thành chuỗi tấn công nhiều giai đoạn.

Rule dựa vào `category` (classtype), không dựa vào sid của Snort, nên nhánh detection
khác (behavior...) dùng lại được nếu cùng xuất ra category tương ứng.

LƯU Ý: nếu event không có category (chưa nạp rule catalog, tức thiếu --rule-path) thì
nhóm có kind dạng "gid:sid" và sẽ không khớp rule nào; mọi nhóm vẫn thành incident đơn lẻ.
Các rule dưới đây chỉ là ví dụ khởi điểm, hãy chỉnh theo dataset của bạn.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import Iterable

from .time_window import AlertGroup


@dataclass(frozen=True)
class Stage:
    name: str
    categories: frozenset[str]
    min_events: int = 1

    def matches(self, g: AlertGroup) -> bool:
        return g.kind in self.categories and g.count >= self.min_events


@dataclass(frozen=True)
class ChainRule:
    name: str
    description: str
    stages: tuple[Stage, ...]
    max_window: float = 3600.0      # giây, từ đầu giai đoạn 1 tới đầu giai đoạn cuối
    same_victim: bool = True        # các giai đoạn phải nhắm cùng một victim


def _stage(name: str, *categories: str, min_events: int = 1) -> Stage:
    return Stage(name, frozenset(categories), min_events)


RECON = _stage("recon", "network-scan", "attempted-recon",
               "successful-recon-limited", "successful-recon-largescale")
EXPLOIT = _stage("exploit", "attempted-admin", "attempted-user", "web-application-attack",
                 "shellcode-detect", "attempted-dos")
LOGIN_ATTACK = _stage("login-attack", "suspicious-login", "default-login-attempt",
                      "unsuccessful-user")
COMPROMISE = _stage("compromise", "successful-admin", "successful-user",
                    "trojan-activity", "malware-cnc")

DEFAULT_RULES: tuple[ChainRule, ...] = (
    ChainRule("recon_to_exploit", "Thăm dò rồi khai thác cùng một đích",
              (RECON, EXPLOIT)),
    ChainRule("exploit_to_compromise", "Khai thác rồi có dấu hiệu bị chiếm quyền",
              (EXPLOIT, COMPROMISE)),
    ChainRule("login_attack_to_compromise", "Dò mật khẩu rồi đăng nhập thành công",
              (LOGIN_ATTACK, COMPROMISE)),
)


def find_chains(groups: Iterable[AlertGroup], rules: Iterable[ChainRule]
                ) -> tuple[list[tuple[ChainRule, list[AlertGroup]]], list[AlertGroup]]:
    """Ghép các nhóm thành chuỗi theo rule (rule đứng trước được ưu tiên).

    Một nhóm chỉ thuộc tối đa một chuỗi. Giai đoạn k phải bắt đầu không sớm hơn giai đoạn
    k-1 và không muộn quá `max_window` kể từ giai đoạn 1; cùng attacker (và cùng victim
    nếu same_victim). Trả về (các chuỗi, các nhóm còn lại)."""
    ordered = sorted(groups, key=lambda g: (g.start, g.end, g.attacker, g.victim, g.kind))
    by_attacker: dict[str, list[int]] = defaultdict(list)
    for i, g in enumerate(ordered):
        by_attacker[g.attacker].append(i)

    used: set[int] = set()
    chains: list[tuple[ChainRule, list[AlertGroup]]] = []

    for rule in rules:
        first = rule.stages[0]
        for i, g1 in enumerate(ordered):
            if i in used or not first.matches(g1):
                continue
            picked = [i]
            for stage in rule.stages[1:]:
                prev = ordered[picked[-1]]
                nxt = next(
                    (j for j in by_attacker[g1.attacker]
                     if j not in used and j not in picked
                     and stage.matches(ordered[j])
                     and ordered[j].start >= prev.start
                     and ordered[j].start - g1.start <= rule.max_window
                     and (not rule.same_victim or ordered[j].victim == g1.victim)),
                    None,
                )
                if nxt is None:
                    picked = []
                    break
                picked.append(nxt)
            if picked:
                used.update(picked)
                chains.append((rule, [ordered[k] for k in picked]))

    leftover = [g for i, g in enumerate(ordered) if i not in used]
    return chains, leftover