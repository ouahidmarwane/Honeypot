from dashboard import geo


def test_demo_location_is_stable_and_plausible():
    a = geo.locate("198.51.100.23", demo=True)
    assert a == geo.locate("198.51.100.23", demo=True)
    assert -90 <= a["lat"] <= 90 and -180 <= a["lon"] <= 180
    assert a["cc"] in {c[1] for c in geo.DEMO_CITIES}


def test_private_and_invalid_ips_are_not_located():
    assert geo.locate("10.0.0.5") is None
    assert geo.locate("127.0.0.1") is None
    assert geo.locate("local") is None
    assert geo.locate("not-an-ip", demo=True) is None


def test_target_from_env(monkeypatch):
    monkeypatch.setenv("HP_MAP_TARGET", "48.85,2.35,Honeypot Paris")
    assert geo.target(False) == {"lat": 48.85, "lon": 2.35, "label": "Honeypot Paris"}
    assert geo.target(True) == geo.DEMO_TARGET
