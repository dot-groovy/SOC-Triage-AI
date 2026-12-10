import re
from dataclasses import dataclass

from .ioc import refang


@dataclass(frozen=True)
class Detection:
    name: str
    technique: str
    severity: str
    patterns: tuple[str, ...]
    min_hits: int = 1


FAILED_LOGON = r"failed password|failed to log ?on|logon failures?|authentication failure|\b4625\b"

DETECTIONS = [
    Detection(
        "Encoded PowerShell command",
        "T1059.001",
        "High",
        (r"powershell", r"\s-(e|ec|en|enc|enco|encod\w*)\s"),
    ),
    Detection(
        "Office application spawned a script interpreter",
        "T1204.002",
        "High",
        (r"(winword|excel|powerpnt|outlook)\.exe", r"\b(powershell|cmd|wscript|cscript|mshta|rundll32)(\.exe)?\b"),
    ),
    Detection(
        "File download by a script or LOLBin",
        "T1105",
        "Medium",
        (r"downloaded file|downloadstring|downloadfile|invoke-webrequest|\biwr\b|certutil.*-urlcache|bitsadmin.*/transfer",),
    ),
    Detection("Certutil decode", "T1140", "Medium", (r"certutil.*-decode",)),
    Detection("Registry Run key persistence", "T1547.001", "Medium", (r"currentversion\\run",)),
    Detection("Scheduled task created", "T1053.005", "Medium", (r"schtasks.*/create",)),
    Detection(
        "Burst of discovery commands",
        "T1087",
        "Medium",
        (r"\bwhoami\b|\bnet1?\s+(user|group|localgroup)\b|ipconfig\s+/all|\bsysteminfo\b|\bnltest\b",),
        min_hits=3,
    ),
    Detection("Repeated failed logons", "T1110", "Medium", (FAILED_LOGON,), min_hits=3),
    Detection(
        "Successful logon after failures",
        "T1078",
        "High",
        (FAILED_LOGON, r"accepted (password|publickey)|\b4624\b|logged on successfully"),
    ),
    Detection("Event log cleared", "T1070.001", "High", (r"wevtutil\s+cl\b|clear-eventlog|\b1102\b",)),
    Detection(
        "LSASS credential dumping",
        "T1003.001",
        "Critical",
        (r"lsass", r"procdump|comsvcs|minidump|mimikatz|sekurlsa"),
    ),
    Detection(
        "Shadow copies deleted",
        "T1490",
        "Critical",
        (r"vssadmin.*delete\s+shadows|wmic.*shadowcopy.*delete",),
    ),
]


def detect(text: str) -> list[dict]:
    text = refang(text)
    hits = []
    for d in DETECTIONS:
        first = re.findall(d.patterns[0], text, re.IGNORECASE)
        if len(first) < d.min_hits:
            continue
        if not all(re.search(p, text, re.IGNORECASE) for p in d.patterns[1:]):
            continue
        evidence = re.search(d.patterns[0], text, re.IGNORECASE).group(0)
        hits.append({"name": d.name, "technique": d.technique, "severity": d.severity, "evidence": evidence})
    return hits
