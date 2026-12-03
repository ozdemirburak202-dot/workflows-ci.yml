from __future__ import annotations

import argparse
import json
import math
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    length = len(value)
    counts = {ch: value.count(ch) for ch in set(value)}
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def is_regular_beacon(timestamps: list[datetime], tolerance_sec: float = 3.0) -> bool:
    if len(timestamps) < 3:
        return False
    ordered = sorted(timestamps)
    intervals = [
        (ordered[i] - ordered[i - 1]).total_seconds()
        for i in range(1, len(ordered))
    ]
    return (max(intervals) - min(intervals)) <= tolerance_sec


def load_config(config_path: str | None) -> dict[str, Any]:
    defaults: dict[str, Any] = {
        "threshold": 35.0,
        "tolerance_sec": 3.0,
        "allowlist_domains": [],
    }
    if not config_path:
        return defaults
    loaded = json.loads(Path(config_path).read_text(encoding="utf-8"))
    defaults.update(loaded)
    return defaults


def analyze_dns(
    events: list[dict[str, Any]],
    threshold: float = 35.0,
    tolerance_sec: float = 3.0,
    allowlist_domains: list[str] | None = None,
) -> list[dict[str, Any]]:
    allowset = {d.strip().lower() for d in (allowlist_domains or [])}
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for ev in events:
        domain = str(ev.get("domain", "")).strip().lower()
        if domain and domain not in allowset:
            grouped[domain].append(ev)

    findings: list[dict[str, Any]] = []
    for domain, items in grouped.items():
        subdomain = domain.split(".")[0] if "." in domain else domain
        entropy = shannon_entropy(subdomain)
        parsed_ts = [
            datetime.fromisoformat(str(x["ts"]).replace("Z", "+00:00"))
            for x in items
            if "ts" in x
        ]
        beacon = is_regular_beacon(parsed_ts, tolerance_sec=tolerance_sec)
        score = round(entropy * 10.0 + len(items) * 2.0 + (15.0 if beacon else 0.0), 2)
        if score >= threshold:
            findings.append({
                "domain": domain,
                "category": "Command and Control",
                "count": len(items),
                "entropy": round(entropy, 2),
                "regular_beacon": beacon,
                "score": score,
            })

    return sorted(findings, key=lambda item: item["score"], reverse=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="DNS beacon ve entropi analiz aracı")
    parser.add_argument("--input", required=True, help="DNS olayları JSON dosyası")
    parser.add_argument("--config", default=None, help="Kural JSON dosyası")
    parser.add_argument("--threshold", type=float, default=None, help="Uyarı eşik puanı")
    args = parser.parse_args()

    cfg = load_config(args.config)
    threshold = args.threshold if args.threshold is not None else float(cfg["threshold"])
    payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
    results = analyze_dns(
        payload,
        threshold=threshold,
        tolerance_sec=float(cfg["tolerance_sec"]),
        allowlist_domains=list(cfg["allowlist_domains"]),
    )
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
  
