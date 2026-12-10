"""English versions of the paper figures (defect detection by depth; first-discovery time per defect)."""
import json, os, sys
import numpy as np, pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_all  # noqa: E402

run = sys.argv[1] if len(sys.argv) > 1 else "main"
run_dir = os.path.join(run_all.ROOT, "results", run)
out_dir = os.path.join(run_dir, "analysis")
df = pd.read_csv(os.path.join(run_dir, "results.csv"))
planted = run_all.planted_bugs()
run_all.setup_mpl()
NAME = {"baseline": "Baseline", "llm": "LLM variant"}

# detection rate by depth
rates = {}
for site, m in planted.items():
    for arm in ("baseline", "llm"):
        sub = df[(df.service == m["service"]) & (df.arm == arm)]
        hit = sub.bug_sites.fillna("").str.split(";").apply(lambda xs: site in xs).mean()
        rates.setdefault((m["depth"], arm), []).append(hit)
depths = ["shallow", "medium", "deep"]
fig, ax = plt.subplots(figsize=(3.45, 2.1)); ax.set_axisbelow(True)
x = np.arange(3)
for j, arm in enumerate(("baseline", "llm")):
    vals = [np.mean(rates[(d, arm)]) * 100 for d in depths]
    bars = ax.bar(x + (j - 0.5) * 0.38, vals, width=0.36, color=run_all.COLOR[arm], hatch=run_all.HATCH[arm],
                  edgecolor="#ffffff", lw=0.8, label=NAME[arm])
    for b_, v in zip(bars, vals):
        ax.text(b_.get_x() + b_.get_width() / 2, v + 2, f"{v:.0f}", ha="center", va="bottom", fontsize=6.5, color="#333333")
ax.set_xticks(x); ax.set_xticklabels(depths)
ax.set_ylabel("Runs that found it, %"); ax.set_ylim(0, 112)
ax.legend(frameon=False, loc="upper right", ncol=2)
fig.tight_layout(); fig.savefig(os.path.join(out_dir, "fig_bugs_by_depth_en.png")); plt.close(fig)

# first-discovery time per defect
times = {}
for _, r in df.iterrows():
    for site, t in json.loads(r.bug_first_s).items():
        lab = planted[site]["bug"] if site in planted else "unplanned"
        times.setdefault((lab, r.arm), []).append(t)
labels = sorted({k[0] for k in times}, key=lambda s: (s == "unplanned", s))
fig, ax = plt.subplots(figsize=(3.45, 2.6)); ax.set_axisbelow(True)
y = np.arange(len(labels))[::-1]
for arm in ("baseline", "llm"):
    first = True
    for yi, lab in zip(y, labels):
        v = times.get((lab, arm))
        if not v:
            continue
        yy = yi + (0.17 if arm == "baseline" else -0.17)
        ax.hlines(yy, min(v), max(v), color=run_all.COLOR[arm], lw=2, alpha=0.6)
        ax.scatter([np.median(v)], [yy], s=22, color=run_all.COLOR[arm], marker="o" if arm == "baseline" else "D",
                   edgecolor="#ffffff", linewidth=0.6, zorder=3, label=NAME[arm] if first else None)
        first = False
ax.set_yticks(y); ax.set_yticklabels(labels)
ax.set_xscale("log"); ax.set_xlim(1, 900)
ax.set_xticks([1, 3, 10, 30, 100, 300, 900]); ax.set_xticklabels(["1", "3", "10", "30", "100", "300", "900"])
ax.set_xlabel("Time of first discovery, s (log scale)")
ax.legend(frameon=False, loc="upper right")
fig.tight_layout(); fig.savefig(os.path.join(out_dir, "fig_bug_times_en.png")); plt.close(fig)
print("ok")
