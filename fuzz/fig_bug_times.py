"""Рисунок: время первого обнаружения каждого дефекта (медиана и размах по прогонам)."""
import json
import os
import sys

import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_all  # noqa: E402

run = sys.argv[1] if len(sys.argv) > 1 else "main"
run_dir = os.path.join(run_all.ROOT, "results", run)
df = pd.read_csv(os.path.join(run_dir, "results.csv"))
planted = run_all.planted_bugs()
run_all.setup_mpl()

times = {}
for _, r in df.iterrows():
    for site, t in json.loads(r.bug_first_s).items():
        label = planted[site]["bug"] if site in planted else "незапл."
        times.setdefault((label, r.arm), []).append(t)
labels = sorted({k[0] for k in times}, key=lambda s: (s == "незапл.", s))
fig, ax = plt.subplots(figsize=(3.45, 2.6))
ax.set_axisbelow(True)
y = np.arange(len(labels))[::-1]
for j, arm in enumerate(("baseline", "llm")):
    first = True
    for yi, lab in zip(y, labels):
        v = times.get((lab, arm))
        if not v:
            continue
        yy = yi + (0.17 if arm == "baseline" else -0.17)
        ax.hlines(yy, min(v), max(v), color=run_all.COLOR[arm], lw=2, alpha=0.6)
        ax.scatter([np.median(v)], [yy], s=22, color=run_all.COLOR[arm],
                   marker="o" if arm == "baseline" else "D", edgecolor="#ffffff", linewidth=0.6, zorder=3,
                   label=run_all.ARM_NAME[arm] if first else None)
        first = False
ax.set_yticks(y)
ax.set_yticklabels(labels)
ax.set_xscale("log")
ax.set_xlim(1, 900)
ax.set_xticks([1, 3, 10, 30, 100, 300, 900])
ax.set_xticklabels(["1", "3", "10", "30", "100", "300", "900"])
ax.set_xlabel("Время первого обнаружения, с (лог. шкала)")
ax.legend(frameon=False, loc="upper right")
fig.tight_layout()
out = os.path.join(run_dir, "analysis", "fig_bug_times.png")
fig.savefig(out)
print(out, labels)
