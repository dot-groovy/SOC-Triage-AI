from soc_assistant.ioc import extract_iocs, is_public_ip, refang

EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"


def test_refang():
    assert refang("hxxps://evil[.]com") == "https://evil.com"


def test_refang_and_extraction():
    iocs = extract_iocs("Connection to hxxp://evil[.]com from 185.220.101.1")
    assert "evil.com" in iocs["domain"]
    assert "185.220.101.1" in iocs["ipv4"]


def test_sha256_is_not_mistaken_for_md5():
    iocs = extract_iocs(f"hash {EICAR_SHA256}")
    assert iocs["sha256"] == [EICAR_SHA256]
    assert iocs["md5"] == []


def test_files_are_not_domains():
    assert extract_iocs("C:\\Windows\\powershell.exe and WINWORD.EXE")["domain"] == []


def test_invalid_ip_is_ignored():
    assert extract_iocs("version 999.1.1.1")["ipv4"] == []


def test_private_ip():
    assert not is_public_ip("10.10.10.25")
    assert is_public_ip("8.8.8.8")
