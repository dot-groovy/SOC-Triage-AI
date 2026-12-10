import ipaddress
import re

PATTERNS = {
    "sha256": r"\b[a-fA-F0-9]{64}\b",
    "sha1": r"\b[a-fA-F0-9]{40}\b",
    "md5": r"\b[a-fA-F0-9]{32}\b",
    "ipv4": r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
    "domain": r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}\b",
}

FILE_EXTENSIONS = (
    ".exe", ".dll", ".sys", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".lnk",
    ".msi", ".scr", ".txt", ".log", ".csv", ".ini", ".cfg", ".conf", ".xml", ".json", ".yml",
    ".yaml", ".py", ".sh", ".zip", ".rar", ".7z", ".iso", ".tmp", ".dat", ".bin",
    ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pdf", ".rtf",
)


def refang(text: str) -> str:
    text = re.sub(r"hxxp", "http", text, flags=re.IGNORECASE)
    text = re.sub(r"\[\.\]|\(\.\)|\[dot\]|\(dot\)", ".", text, flags=re.IGNORECASE)
    return text.replace("[:]", ":")


def _is_valid_ip(ip: str) -> bool:
    try:
        ipaddress.ip_address(ip)
        return True
    except ValueError:
        return False


def is_public_ip(ip: str) -> bool:
    return ipaddress.ip_address(ip).is_global


def extract_iocs(text: str) -> dict[str, list[str]]:
    text = refang(text)
    iocs = {kind: sorted(set(re.findall(pattern, text))) for kind, pattern in PATTERNS.items()}
    iocs["ipv4"] = [ip for ip in iocs["ipv4"] if _is_valid_ip(ip)]
    iocs["domain"] = sorted(
        {d.lower() for d in iocs["domain"] if not d.lower().endswith(FILE_EXTENSIONS)}
    )
    return iocs
