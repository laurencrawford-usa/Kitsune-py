import csv
import json
from pathlib import Path

root = Path("snort/results")
rows = []

for dataset in ["syn_dos", "os_scan", "arp_mitm", "mirai"]:
    for mode, folder in [
        ("baseline", "benchmark_baseline_20261204_201518"),
        ("custom", "benchmark_custom")
    ]:
        path = root / dataset / folder / "metrics.json"

        if not path.exists():
            print("Missing:", path)
            continue

        metrics = json.loads(path.read_text())

        rows.append({
            "dataset": dataset,
            "configuration": mode,
            **metrics
        })

output = root / "summary.csv"

with output.open("w", newline="") as f:
    writer = csv.DictWriter(
        f, fieldnames=list(rows[0].keys())
    )
    writer.writeheader()
    writer.writerows(rows)

print(f"Saved {len(rows)} experiments to {output}")

for row in rows:
    print(
        row["dataset"],
        row["configuration"],
        f'Accuracy={row["accuracy"]:.2%}',
        f'Recall={row["recall"]:.2%}',
        f'F1={row["f1_score"]:.2%}'
    )
