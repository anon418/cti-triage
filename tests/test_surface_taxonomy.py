from __future__ import annotations

from cti_triage.surface_taxonomy import detect_surface


def test_surface_taxonomy_classifies_identity_auth_from_id_hostname_and_login_path():
    surface_class, signals = detect_surface(value="https://id.company.com/login")
    assert surface_class == "identity_auth"
    assert any(signal["field"] == "hostname" and signal["term"] == "id" for signal in signals)
    assert any(signal["field"] == "path" and signal["term"] == "login" for signal in signals)


def test_surface_taxonomy_classifies_identity_auth_from_adfs_path():
    surface_class, signals = detect_surface(value="https://login.company.com/adfs/ls")
    assert surface_class == "identity_auth"
    assert any(signal["term"] == "adfs" for signal in signals)


def test_surface_taxonomy_classifies_mail_collaboration_from_webmail_and_owa():
    surface_class, signals = detect_surface(value="https://webmail.company.com/owa")
    assert surface_class == "mail_collaboration"
    assert any(signal["term"] == "webmail" for signal in signals)
    assert any(signal["term"] == "owa" for signal in signals)


def test_surface_taxonomy_classifies_remote_access_from_citrix_hostname():
    surface_class, signals = detect_surface(value="https://citrix.company.com")
    assert surface_class == "remote_access"
    assert any(signal["term"] == "citrix" for signal in signals)


def test_surface_taxonomy_does_not_match_random_admin_string_as_hostname():
    surface_class, signals = detect_surface(value="random string with admin token")
    assert surface_class is None
    assert signals == []


def test_surface_taxonomy_tag_excerpt_does_not_truncate_internal_access_surface():
    surface_class, signals = detect_surface(tags=["seed_candidate", "internal_access_surface", "gateway"])
    assert surface_class == "gateway_portal"
    gateway_signal = next(signal for signal in signals if signal["field"] == "tags" and signal["term"] == "gateway")
    assert gateway_signal["excerpt"] == "gateway"
    assert "rnal_access_surface" not in gateway_signal["excerpt"]
