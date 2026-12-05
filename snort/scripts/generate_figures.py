import csv
from pathlib import Path
import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt

root = Path("snort")
output = root / "confusion_matrices"
output.mkdir(exist_ok=True)

with (root / "results/summary.csv").open() as f:
    rows = list(csv.DictReader(f))

names = {
    "syn_dos": "SYN DoS",
    "os_scan": "OS Scan",
    "arp_mitm": "ARP MitM",
    "mirai": "Mirai"
}

fig, axes = plt.subplots(4, 2, figsize=(12, 17))

for i, row in enumerate(rows):
    dataset = row["dataset"]
    mode = row["configuration"]

    tn = int(row["true_negatives"])
    fp = int(row["false_positives"])
    fn = int(row["false_negatives"])
    tp = int(row["true_positives"])

    matrix = [[tn, fp], [fn, tp]]

    def draw(ax):
        ax.imshow(
            [[1, 0], [0, 1]],
            cmap="Blues",
            vmin=0,
            vmax=2
        )

        for y in range(2):
            for x in range(2):
                ax.text(
                    x, y, f"{matrix[y][x]:,}",
                    ha="center", va="center",
                    fontsize=13, fontweight="bold"
                )

        ax.set_xticks([0, 1], ["Normal", "Attack"])
        ax.set_yticks([0, 1], ["Normal", "Attack"])
        ax.set_xlabel("Predicted")
        ax.set_ylabel("Actual")
        ax.set_title(
            f"{names[dataset]} - {mode.title()}"
        )

    draw(axes[i // 2, i % 2])

    single, ax = plt.subplots(figsize=(5, 4))
    draw(ax)

    single.tight_layout()
    single.savefig(
        output / f"{dataset}_{mode}.png",
        dpi=300
    )
    plt.close(single)

fig.tight_layout()
fig.savefig(output / "all_confusion_matrices.png", dpi=300)
plt.close(fig)

print("Generated eight individual matrices and one combined figure.")
