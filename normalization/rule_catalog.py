"""Rule catalog: đọc file .rules của Snort để làm giàu event (signature, category,
priority, severity).

Nguồn của từng trường:
  signature -> option  msg
  category  -> option  classtype (+ tên mô tả từ bảng classification)
  priority  -> option  priority của rule; nếu không có thì lấy theo classtype
               trong classification.config (mặc định của Snort)
  severity  -> KHÔNG có trong Snort; suy ra từ priority (SEVERITY_BY_PRIORITY),
               có thể ghi đè theo sid bằng severity_overrides.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, Optional, Tuple, Union

log = logging.getLogger(__name__)

# classtype -> (mô tả, priority mặc định). Bảng mặc định của Snort;
# nạp classification.config thật của bạn để ghi đè (load_classification_config).
DEFAULT_CLASSIFICATIONS: Dict[str, Tuple[str, int]] = {
    "not-suspicious": ("Not Suspicious Traffic", 3),
    "unknown": ("Unknown Traffic", 3),
    "bad-unknown": ("Potentially Bad Traffic", 2),
    "attempted-recon": ("Attempted Information Leak", 2),
    "successful-recon-limited": ("Information Leak", 2),
    "successful-recon-largescale": ("Large Scale Information Leak", 2),
    "attempted-dos": ("Attempted Denial of Service", 2),
    "successful-dos": ("Denial of Service", 2),
    "attempted-user": ("Attempted User Privilege Gain", 1),
    "unsuccessful-user": ("Unsuccessful User Privilege Gain", 1),
    "successful-user": ("Successful User Privilege Gain", 1),
    "attempted-admin": ("Attempted Administrator Privilege Gain", 1),
    "successful-admin": ("Successful Administrator Privilege Gain", 1),
    "rpc-portmap-decode": ("Decode of an RPC Query", 2),
    "shellcode-detect": ("Executable Code was Detected", 1),
    "string-detect": ("A Suspicious String was Detected", 3),
    "suspicious-filename-detect": ("A Suspicious Filename was Detected", 2),
    "suspicious-login": ("An Attempted Login Using a Suspicious Username was Detected", 2),
    "system-call-detect": ("A System Call was Detected", 2),
    "tcp-connection": ("A TCP Connection was Detected", 4),
    "trojan-activity": ("A Network Trojan was Detected", 1),
    "unusual-client-port-connection": ("A Client was Using an Unusual Port", 2),
    "network-scan": ("Detection of a Network Scan", 3),
    "denial-of-service": ("Detection of a Denial of Service Attack", 2),
    "non-standard-protocol": ("Detection of a Non-Standard Protocol or Event", 2),
    "web-application-attack": ("Web Application Attack", 1),
    "web-application-activity": ("Access to a Potentially Vulnerable Web Application", 2),
    "misc-activity": ("Misc Activity", 3),
    "misc-attack": ("Misc Attack", 2),
    "icmp-event": ("Generic ICMP Event", 3),
    "inappropriate-content": ("Inappropriate Content was Detected", 1),
    "policy-violation": ("Potential Corporate Privacy Violation", 1),
    "default-login-attempt": ("Attempt to Login By a Default Username and Password", 2),
    "sdf": ("Sensitive Data", 2),
    "file-format": ("Known Malicious File or File Based Exploit", 1),
    "malware-cnc": ("Known Malware Command and Control Traffic", 1),
    "client-side-exploit": ("Known Client Side Exploit Attempt", 1),
}

# Quy ước của dự án (không phải của Snort) - chỉnh tại đây nếu cần.
SEVERITY_BY_PRIORITY: Dict[int, str] = {
    1: "high",
    2: "medium",
    3: "low",
    4: "informational",
}
DEFAULT_SEVERITY = "informational"  # priority >= 5 hoặc không xác định


def severity_from_priority(priority: Optional[int]) -> Optional[str]:
    if priority is None:
        return None
    return SEVERITY_BY_PRIORITY.get(priority, DEFAULT_SEVERITY)


@dataclass
class RuleInfo:
    gid: int
    sid: int
    rev: int
    msg: Optional[str]
    classtype: Optional[str]
    priority: Optional[int]     # đã resolve (rule > classification)


def load_classification_config(path: Union[str, Path]) -> Dict[str, Tuple[str, int]]:
    """Đọc classification.config: `config classification: name,description,priority`."""
    out: Dict[str, Tuple[str, int]] = {}
    for line in Path(path).read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        m = re.match(r"config\s+classification\s*:\s*(.+)$", line)
        if not m:
            continue
        parts = [p.strip() for p in m.group(1).split(",")]
        if len(parts) >= 3 and parts[2].isdigit():
            out[parts[0]] = (parts[1], int(parts[2]))
    return out


def _split_options(body: str):
    """Tách các option theo ';' nhưng bỏ qua ';' nằm trong chuỗi "..."."""
    opts, buf, in_q, esc = [], [], False, False
    for ch in body:
        if esc:
            buf.append(ch); esc = False; continue
        if ch == "\\":
            buf.append(ch); esc = True; continue
        if ch == '"':
            in_q = not in_q
        if ch == ";" and not in_q:
            opts.append("".join(buf).strip()); buf = []
        else:
            buf.append(ch)
    if "".join(buf).strip():
        opts.append("".join(buf).strip())
    return opts


def _logical_lines(text: str):
    """Ghép các dòng kết thúc bằng '\\' thành một dòng rule; bỏ comment/dòng trống."""
    cur = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if not cur and (not line.strip() or line.lstrip().startswith("#")):
            continue
        if line.endswith("\\"):
            cur += line[:-1].strip() + " "
            continue
        yield (cur + line.strip()).strip()
        cur = ""
    if cur.strip():
        yield cur.strip()


class RuleCatalog:
    def __init__(self,
                 classifications: Optional[Dict[str, Tuple[str, int]]] = None,
                 severity_overrides: Optional[Dict[Tuple[int, int], str]] = None,
                 fallback_rev: bool = True) -> None:
        self.classifications = dict(DEFAULT_CLASSIFICATIONS)
        if classifications:
            self.classifications.update(classifications)
        # {(gid, sid): "critical"} - ghi đè severity cho từng rule cụ thể
        self.severity_overrides = severity_overrides or {}
        # fallback_rev=True : không thấy đúng rev thì dùng rev cao nhất của (gid, sid)
        # fallback_rev=False: bắt buộc khớp chính xác (gid, sid, rev)
        self.fallback_rev = fallback_rev
        self.rules: Dict[Tuple[int, int, int], RuleInfo] = {}
        self._latest: Dict[Tuple[int, int], RuleInfo] = {}   # (gid, sid) -> rev cao nhất

    # ---- nạp rule ------------------------------------------------------
    def load_rules_file(self, path: Union[str, Path]) -> int:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        n = 0
        for line in _logical_lines(text):
            info = self._parse_rule(line)
            if info:
                self.add_rule(info)
                n += 1
        log.info("đã nạp %d rule từ %s", n, path)
        return n

    def add_rule(self, info: RuleInfo) -> None:
        """Đăng ký 1 rule. Dùng được cho rule built-in (gid != 1) không nằm trong file .rules."""
        self.rules[(info.gid, info.sid, info.rev)] = info
        cur = self._latest.get((info.gid, info.sid))
        if cur is None or info.rev >= cur.rev:
            self._latest[(info.gid, info.sid)] = info

    def load_rules_path(self, path: Union[str, Path, Iterable[Union[str, Path]]]) -> int:
        """Nạp 1 file .rules, 1 thư mục (đệ quy *.rules) hoặc một danh sách các đường dẫn."""
        if isinstance(path, (str, Path)):
            p = Path(path)
            if p.is_dir():
                return sum(self.load_rules_file(f) for f in sorted(p.rglob("*.rules")))
            return self.load_rules_file(p)
        return sum(self.load_rules_path(x) for x in path)

    def _parse_rule(self, line: str) -> Optional[RuleInfo]:
        lp, rp = line.find("("), line.rfind(")")
        if lp < 0 or rp < lp:
            log.warning("bỏ qua rule không hợp lệ: %.80s", line)
            return None
        opts: Dict[str, str] = {}
        for o in _split_options(line[lp + 1:rp]):
            k, _, v = o.partition(":")
            opts.setdefault(k.strip(), v.strip())   # giữ giá trị đầu tiên
        if "sid" not in opts:
            log.warning("rule không có sid: %.80s", line)
            return None
        msg = opts.get("msg")
        if msg and len(msg) >= 2 and msg[0] == msg[-1] == '"':
            msg = msg[1:-1]
        classtype = opts.get("classtype")
        priority = int(opts["priority"]) if opts.get("priority", "").isdigit() else None
        if priority is None and classtype:
            if classtype in self.classifications:
                priority = self.classifications[classtype][1]
            else:
                log.warning("sid %s: classtype %r không có trong bảng classification",
                            opts["sid"], classtype)
        try:
            return RuleInfo(gid=int(opts.get("gid", 1)), sid=int(opts["sid"]),
                            rev=int(opts.get("rev", 1)), msg=msg,
                            classtype=classtype, priority=priority)
        except ValueError:
            log.warning("bỏ qua rule có gid/sid/rev không hợp lệ: %.120s", line)
            return None

    # ---- tra cứu ---------------------------------------------------------
    def lookup(self, gid: int, sid: int, rev: int) -> Optional[RuleInfo]:
        """Ưu tiên khớp đúng (gid, sid, rev). Nếu không có và fallback_rev=True thì
        trả về rev cao nhất của (gid, sid) - người gọi so info.rev với rev để biết có lệch."""
        info = self.rules.get((gid, sid, rev))
        if info is None and self.fallback_rev:
            info = self._latest.get((gid, sid))
        return info

    def category_name(self, classtype: Optional[str]) -> Optional[str]:
        if classtype is None:
            return None
        return self.classifications.get(classtype, (None, 0))[0]

    def severity(self, info: RuleInfo) -> Optional[str]:
        return (self.severity_overrides.get((info.gid, info.sid))
                or severity_from_priority(info.priority))


def build_catalog(rules: Optional[Union[str, Path, Iterable[Union[str, Path]]]] = None,
                  classification_path: Optional[Union[str, Path]] = None,
                  **kwargs) -> RuleCatalog:
    """Tạo RuleCatalog 1 lần (dùng chung cho mọi capture) thay vì nạp lại cho từng file."""
    cls = load_classification_config(classification_path) if classification_path else None
    catalog = RuleCatalog(classifications=cls, **kwargs)
    if rules:
        catalog.load_rules_path(rules)
    return catalog
