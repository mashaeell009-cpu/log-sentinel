from log_sentinel import parse, analyze


def types(path):
    return {f["type"] for f in analyze(parse(path, 2026))}


def test_detects_all_scenarios():
    t = types("sample_auth.log")
    assert {"BRUTE_FORCE", "PASSWORD_SPRAY", "POSSIBLE_COMPROMISE", "ROOT_LOGIN"} <= t


def test_clean_login_not_flagged():
    findings = analyze(parse("sample_auth.log", 2026))
    assert not any(f["ip"] == "192.0.2.10" for f in findings)
