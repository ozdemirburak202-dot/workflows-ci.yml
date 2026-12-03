from hunter import analyze_dns, shannon_entropy


def test_entropy_and_beacon_detection() -> None:
    assert shannon_entropy("") == 0.0
    events = [
        {"ts": "2026-12-03T10:00:00+00:00", "domain": "alpha1.tunnel.example"},
        {"ts": "2026-12-03T10:00:05+00:00", "domain": "bravo2.tunnel.example"},
        {"ts": "2026-12-03T10:00:10+00:00", "domain": "charlie3.tunnel.example"},
    ]
    results = analyze_dns(events, threshold=25.0)
    assert len(results) == 1
    assert results[0]["regular_beacon"] is True
