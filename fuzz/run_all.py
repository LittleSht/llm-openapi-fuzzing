"""Статистический анализ результатов по плану, зафиксированному в статье.

Читает results/<run>/results.csv и пишет в results/<run>/analysis/:
  summary.md   — все числа и решения по гипотезам (для вставки в статью);
  summary.json — то же в машиночитаемом виде;
  table_*.csv  — таблицы по сервисам, дефектам и классам CWE;
  fig_*.png    — рисунки (кривые Каплана–Мейера, покрытие, обнаружение по глубине).

Запуск:  python fuzz/run_all.py                 (результаты основного эксперимента)
         python fuzz/run_all.py --run smoke      (результаты проверки)
"""
import argparse
import json
import os
import re
import sys
import warnings

import numpy as np
import pandas as pd
from scipy import stats

warnings.filterwarnings("ignore")
import matplotlib  # noqa: E402
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import statsmodels.api as sm  # noqa: E402
import statsmodels.formula.api as smf  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ARM_NAME = {"baseline": "Базовая линия", "llm": "LLM-плечо"}
COLOR = {"baseline": "#257de0", "llm": "#f47230"}  # проверено валидатором палитры
STYLE = {"baseline": "-", "llm": "--"}
HATCH = {"baseline": "", "llm": "////"}
B = 10_000
RNG = np.random.default_rng(2026)


# ---------------------------------------------------------------- статистика
def cliffs_delta(x, y):
    x, y = np.asarray(x, float), np.asarray(y, float)
    if len(x) == 0 or len(y) == 0:
        return np.nan
    diff = np.sign(x[:, None] - y[None, :])
    return float(diff.mean())


def magnitude(d):
    if d is None or np.isnan(d):
        return "—"
    a = abs(d)
    return "пренебрежимый" if a < 0.147 else "малый" if a < 0.33 else "средний" if a < 0.474 else "большой"


def mwu(x, y):
    x, y = np.asarray(x, float), np.asarray(y, float)
    if len(x) < 2 or len(y) < 2:
        return np.nan
    if np.all(x == x[0]) and np.all(y == y[0]) and x[0] == y[0]:
        return 1.0
    # точный перестановочный критерий (для малых выборок — полный перебор)
    method = stats.PermutationMethod(n_resamples=99_999, random_state=2026)
    return float(stats.mannwhitneyu(x, y, alternative="two-sided", method=method).pvalue)


def bh_adjust(p):
    p = np.asarray(p, float)
    out = np.full_like(p, np.nan)
    ok = ~np.isnan(p)
    q = p[ok]
    n = len(q)
    if n == 0:
        return out
    order = np.argsort(q)
    ranked = q[order] * n / np.arange(1, n + 1)
    ranked = np.minimum.accumulate(ranked[::-1])[::-1]
    adj = np.empty(n)
    adj[order] = np.minimum(ranked, 1.0)
    out[ok] = adj
    return out


def km_curve(t, e):
    """Оценка Каплана–Мейера с доверительной полосой (формула Гринвуда, лог-лог)."""
    t, e = np.asarray(t, float), np.asarray(e, int)
    times = np.unique(t[e == 1])
    s, var_sum = 1.0, 0.0
    xs, ys, lo, hi = [0.0], [1.0], [1.0], [1.0]
    for u in times:
        n = np.sum(t >= u)
        d = np.sum((t == u) & (e == 1))
        if n == 0:
            continue
        s *= 1 - d / n
        if n > d:
            var_sum += d / (n * (n - d))
        xs.append(u); ys.append(s)
        if 0 < s < 1 and var_sum > 0:
            se = np.sqrt(var_sum) / abs(np.log(s))
            lo.append(s ** np.exp(1.96 * se)); hi.append(s ** np.exp(-1.96 * se))
        else:
            lo.append(s); hi.append(s)
    return np.array(xs), np.array(ys), np.array(lo), np.array(hi)


def km_median(t, e):
    xs, ys, _, _ = km_curve(t, e)
    below = np.where(ys <= 0.5)[0]
    return float(xs[below[0]]) if len(below) else None


def logrank_stratified(df):
    """Лог-ранговый критерий, стратифицированный по сервисам."""
    o_minus_e, var = 0.0, 0.0
    for _, g in df.groupby("service"):
        t, e, grp = g["ttfb_s"].to_numpy(float), g["ttfb_event"].to_numpy(int), (g["arm"] == "llm").to_numpy()
        for u in np.unique(t[e == 1]):
            at_risk = t >= u
            n, n1 = at_risk.sum(), (at_risk & grp).sum()
            d = ((t == u) & (e == 1)).sum()
            d1 = ((t == u) & (e == 1) & grp).sum()
            if n < 2:
                continue
            o_minus_e += d1 - d * n1 / n
            var += d * (n1 / n) * (1 - n1 / n) * (n - d) / (n - 1)
    if var <= 0:
        return np.nan, np.nan
    chi2 = o_minus_e ** 2 / var
    return float(chi2), float(stats.chi2.sf(chi2, 1))


def stratified_bootstrap_mean(df, col, arm):
    """Средняя по прогонам с ресэмплингом прогонов внутри каждого сервиса."""
    groups = [g[col].dropna().to_numpy(float) for _, g in df[df["arm"] == arm].groupby("service")]
    groups = [g for g in groups if len(g)]
    if not groups:
        return np.nan, (np.nan, np.nan), None
    est = np.mean(np.concatenate(groups))
    boots = np.empty(B)
    for i in range(B):
        boots[i] = np.mean(np.concatenate([RNG.choice(g, len(g)) for g in groups]))
    return float(est), (float(np.percentile(boots, 2.5)), float(np.percentile(boots, 97.5))), boots


# ---------------------------------------------------------------- дефекты
def planted_bugs():
    """Разметка заложенных дефектов из комментариев BUG-... в исходниках сервисов."""
    pat = re.compile(r"#\s*BUG-(\w+)\s+(CWE-\d+)\s+(shallow|medium|deep)")
    bugs = {}
    sdir = os.path.join(ROOT, "services")
    for fn in sorted(os.listdir(sdir)):
        if not fn.endswith(".py") or fn in ("common.py", "__init__.py"):
            continue
        with open(os.path.join(sdir, fn), encoding="utf-8") as f:
            for i, line in enumerate(f, 1):
                m = pat.search(line)
                if m:
                    bugs[f"{fn}:{i}"] = {"bug": m.group(1), "cwe": m.group(2), "depth": m.group(3),
                                         "service": fn[:-3]}
    return bugs


# ---------------------------------------------------------------- вывод
def fmt_p(p, eq=True):
    """eq=True: «= 0,012» / «< 0,001» для текста «p …»; eq=False — для ячеек таблицы."""
    if p is None or (isinstance(p, float) and np.isnan(p)):
        return "—"
    if p < 0.001:
        return "< 0,001"
    v = f"{p:.3f}".replace(".", ",")
    return f"= {v}" if eq else v


def num(x, d=2):
    if x is None or (isinstance(x, float) and np.isnan(x)):
        return "—"
    return f"{x:.{d}f}".replace(".", ",")


def pct(x, d=1):
    return "—" if x is None or (isinstance(x, float) and np.isnan(x)) else f"{100 * x:.{d}f}".replace(".", ",") + " %"


def setup_mpl():
    plt.rcParams.update({
        "font.family": "serif", "font.serif": ["Times New Roman", "Liberation Serif", "DejaVu Serif"],
        "font.size": 8, "axes.titlesize": 8, "axes.labelsize": 8, "legend.fontsize": 7,
        "xtick.labelsize": 7, "ytick.labelsize": 7, "axes.spines.top": False, "axes.spines.right": False,
        "axes.edgecolor": "#6b6b6b", "axes.linewidth": 0.6, "xtick.color": "#4a4a4a", "ytick.color": "#4a4a4a",
        "axes.grid": True, "grid.color": "#e6e6e6", "grid.linewidth": 0.5, "savefig.dpi": 300,
    })


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", default="main", help="папка внутри results/: main, smoke, …")
    ap.add_argument("--allow-fake", action="store_true")
    args = ap.parse_args()

    run_dir = os.path.join(ROOT, "results", args.run)
    csv_path = os.path.join(run_dir, "results.csv")
    if not os.path.exists(csv_path):
        sys.exit(f"[ОШИБКА] Нет {csv_path}. Сначала выполните прогоны.")
    df = pd.read_csv(csv_path)
    fake = bool((df["generator"] == "fake").any())
    if fake and not (args.allow_fake or args.run == "smoke"):
        sys.exit("[ОШИБКА] В данных есть прогоны со значениями-заглушкой. Такие результаты нельзя использовать в статье.")
    out = os.path.join(run_dir, "analysis")
    os.makedirs(out, exist_ok=True)
    setup_mpl()
    services = sorted(df["service"].unique())
    reps = df.groupby(["service", "arm"]).size()
    S = {"run": args.run, "fake_values": fake, "n_trials": int(len(df)),
         "services": services, "repeats_min": int(reps.min()), "repeats_max": int(reps.max()),
         "budget_s": int(df["budget_s"].iloc[0]), "generator": sorted(df.loc[df.arm == "llm", "generator"].unique())}

    # ---------------- по сервисам: покрытие, дефекты, валидность, цепочки
    metrics = [("cov_line", "Покрытие строк"), ("cov_branch", "Покрытие ветвей"),
               ("bugs_unique", "Уникальные дефекты"), ("validity", "Доля валидных запросов"),
               ("chain_max", "Макс. длина цепочки")]
    rows = []
    for col, title in metrics:
        ps = []
        block = []
        for svc in services:
            b = df[(df.service == svc) & (df.arm == "baseline")][col].dropna()
            l = df[(df.service == svc) & (df.arm == "llm")][col].dropna()
            d = cliffs_delta(l, b)
            p = mwu(l, b)
            ps.append(p)
            block.append({"metric": col, "metric_ru": title, "service": svc,
                          "median_baseline": b.median(), "median_llm": l.median(),
                          "mean_baseline": b.mean(), "mean_llm": l.mean(),
                          "cliffs_delta": d, "effect": magnitude(d), "p_mw": p})
        for r, pa in zip(block, bh_adjust(ps)):
            r["p_bh"] = pa
        rows += block
    per_svc = pd.DataFrame(rows)
    per_svc.to_csv(os.path.join(out, "table_per_service.csv"), index=False)

    # ---------------- покрытие: модель с фиксированным эффектом сервиса
    cov = {}
    for col in ("cov_line", "cov_branch"):
        d = df.dropna(subset=[col]).copy()
        d["y"] = d[col] * 100
        m = smf.ols("y ~ C(arm, Treatment('baseline')) + C(service)", d).fit(cov_type="HC3")
        k = [x for x in m.params.index if x.startswith("C(arm")][0]
        ci = m.conf_int().loc[k]
        cov[col] = {"diff_pp": float(m.params[k]), "ci_pp": [float(ci[0]), float(ci[1])], "p": float(m.pvalues[k]),
                    "median_baseline": float(d[d.arm == "baseline"][col].median()),
                    "median_llm": float(d[d.arm == "llm"][col].median()),
                    "services_sig_llm_better": int(((per_svc.metric == col) & (per_svc.p_bh < 0.05)
                                                    & (per_svc.cliffs_delta > 0)).sum()),
                    "services_sig_baseline_better": int(((per_svc.metric == col) & (per_svc.p_bh < 0.05)
                                                         & (per_svc.cliffs_delta < 0)).sum())}
    S["coverage"] = cov

    # ---------------- H1: пуассоновская регрессия по числу дефектов
    keep = df.groupby("service")["bugs_unique"].transform("sum") > 0
    d1 = df[keep].copy()
    h1 = {"services_used": sorted(d1.service.unique()),
          "total_baseline": int(df[df.arm == "baseline"].bugs_unique.sum()),
          "total_llm": int(df[df.arm == "llm"].bugs_unique.sum()),
          "mean_baseline": float(df[df.arm == "baseline"].bugs_unique.mean()),
          "mean_llm": float(df[df.arm == "llm"].bugs_unique.mean())}
    formula = "bugs_unique ~ C(arm, Treatment('baseline')) + C(service)"
    try:
        pois = smf.glm(formula, d1, family=sm.families.Poisson()).fit()
        disp = float(pois.pearson_chi2 / pois.df_resid) if pois.df_resid > 0 else np.nan
        model, used = pois, "Пуассон"
        if not np.isnan(disp) and disp > 1.5:
            nb = smf.negativebinomial(formula, d1).fit(disp=0, maxiter=200)
            model, used = nb, "отрицательная биномиальная"
        k = [x for x in model.params.index if x.startswith("C(arm")][0]
        ci = model.conf_int().loc[k]
        irr, lo, hi, p = float(np.exp(model.params[k])), float(np.exp(ci[0])), float(np.exp(ci[1])), float(model.pvalues[k])
        h1.update({"model": used, "dispersion": disp, "irr": irr, "ci": [lo, hi], "p": p,
                   "supported": bool(irr >= 1.30 and lo > 1.0)})
    except Exception as e:  # модель не сошлась (например, все счётчики одинаковы)
        h1.update({"model": f"не оценена: {e}", "irr": np.nan, "ci": [np.nan, np.nan], "p": np.nan,
                   "supported": False})
    S["H1"] = h1

    # ---------------- H2: доля валидных запросов (bootstrap внутри сервисов)
    vb, cib, bb = stratified_bootstrap_mean(df, "validity", "baseline")
    vl, cil, bl = stratified_bootstrap_mean(df, "validity", "llm")
    diff_ci = [float(np.percentile(bl - bb, 2.5)), float(np.percentile(bl - bb, 97.5))] if bb is not None and bl is not None else [np.nan, np.nan]
    S["H2"] = {"validity_baseline": vb, "ci_baseline": list(cib), "validity_llm": vl, "ci_llm": list(cil),
               "diff": vl - vb, "ci_diff": diff_ci, "supported": bool(cil[0] >= 0.80)}

    # ---------------- H3: длина цепочек
    cb = df[df.arm == "baseline"].chain_max
    cl = df[df.arm == "llm"].chain_max
    d3 = cliffs_delta(cl, cb)
    p3 = mwu(cl, cb)
    u3 = float(stats.mannwhitneyu(cl, cb, alternative="two-sided").statistic) if len(cl) and len(cb) else np.nan
    if np.isnan(p3):
        p3 = 1.0
    S["H3"] = {"median_baseline": float(cb.median()), "median_llm": float(cl.median()),
               "mean_baseline": float(cb.mean()), "mean_llm": float(cl.mean()),
               "U": u3, "p": p3, "cliffs_delta": d3, "effect": magnitude(d3),
               "supported": bool(p3 < 0.05 and d3 > 0)}

    # ---------------- время до первого дефекта
    chi2, plr = logrank_stratified(df)
    S["TTFB"] = {"median_baseline_s": km_median(df[df.arm == "baseline"].ttfb_s, df[df.arm == "baseline"].ttfb_event),
                 "median_llm_s": km_median(df[df.arm == "llm"].ttfb_s, df[df.arm == "llm"].ttfb_event),
                 "censored_baseline": int((df[df.arm == "baseline"].ttfb_event == 0).sum()),
                 "censored_llm": int((df[df.arm == "llm"].ttfb_event == 0).sum()),
                 "logrank_chi2": chi2, "logrank_p": plr}

    # ---------------- дефекты по заложенной разметке и классам CWE
    planted = planted_bugs()
    found_rows, unplanned = [], {}
    n_runs = df.groupby(["service", "arm"]).size().to_dict()
    for site, meta in planted.items():
        r = {"bug": meta["bug"], "service": meta["service"], "cwe": meta["cwe"], "depth": meta["depth"], "site": site}
        for arm in ("baseline", "llm"):
            sub = df[(df.service == meta["service"]) & (df.arm == arm)]
            hits = sub.bug_sites.fillna("").str.split(";").apply(lambda xs: site in xs).sum()
            r[f"rate_{arm}"] = hits / max(n_runs.get((meta["service"], arm), 0), 1)
        found_rows.append(r)
    for _, row in df.iterrows():
        for site in str(row.bug_sites).split(";") if isinstance(row.bug_sites, str) else []:
            if site and site not in planted:
                key = (row.service, site)
                unplanned.setdefault(key, {"baseline": 0, "llm": 0})
                unplanned[key][row.arm] += 1
    bugs_tab = pd.DataFrame(found_rows).sort_values(["service", "bug"])
    bugs_tab.to_csv(os.path.join(out, "table_planted_bugs.csv"), index=False)
    by_depth = bugs_tab.groupby("depth")[["rate_baseline", "rate_llm"]].mean().reindex(["shallow", "medium", "deep"])
    by_cwe = bugs_tab.groupby("cwe").agg(n=("bug", "size"),
                                         found_ever_baseline=("rate_baseline", lambda s: int((s > 0).sum())),
                                         found_ever_llm=("rate_llm", lambda s: int((s > 0).sum())),
                                         rate_baseline=("rate_baseline", "mean"), rate_llm=("rate_llm", "mean"))
    by_cwe.to_csv(os.path.join(out, "table_bugs_by_cwe.csv"))
    S["planted"] = {"n": len(planted),
                    "found_ever_baseline": int((bugs_tab.rate_baseline > 0).sum()),
                    "found_ever_llm": int((bugs_tab.rate_llm > 0).sum()),
                    "by_depth": {k: {"baseline": float(v.rate_baseline), "llm": float(v.rate_llm)}
                                 for k, v in by_depth.iterrows() if not np.isnan(v.rate_baseline)}}
    S["unplanned"] = [{"service": k[0], "site": k[1], "runs_baseline": v["baseline"], "runs_llm": v["llm"]}
                      for k, v in sorted(unplanned.items())]

    # ---------------- рисунки
    tag = "  [ЗАГЛУШКА: не для статьи]" if fake else ""
    # (1) Каплан–Мейер
    fig, ax = plt.subplots(figsize=(3.45, 2.3))
    ax.set_axisbelow(True)
    for arm in ("baseline", "llm"):
        g = df[df.arm == arm]
        xs, ys, lo, hi = km_curve(g.ttfb_s / 60, g.ttfb_event)
        xs = np.append(xs, df.budget_s.max() / 60); ys = np.append(ys, ys[-1])
        lo = np.append(lo, lo[-1]); hi = np.append(hi, hi[-1])
        ax.step(xs, ys, where="post", color=COLOR[arm], lw=2, ls=STYLE[arm], label=ARM_NAME[arm])
        ax.fill_between(xs, lo, hi, step="post", color=COLOR[arm], alpha=0.12, lw=0)
    ax.set_xlabel("Время, мин"); ax.set_ylabel("Доля прогонов без дефекта")
    ax.set_ylim(0, 1.02); ax.set_xlim(0, df.budget_s.max() / 60)
    ax.legend(frameon=False, loc="upper right")
    if fake: ax.set_title(tag.strip(), color="#b00020")
    fig.tight_layout(); fig.savefig(os.path.join(out, "fig_km.png")); plt.close(fig)

    # (2) покрытие строк по сервисам: точки отдельных прогонов + медиана
    fig, ax = plt.subplots(figsize=(3.45, 2.3))
    ax.set_axisbelow(True)
    pos = np.arange(len(services))
    jit = np.random.default_rng(7)
    for j, arm in enumerate(("baseline", "llm")):
        for i, svc in enumerate(services):
            v = df[(df.service == svc) & (df.arm == arm)].cov_line.dropna().to_numpy() * 100
            if not len(v):
                continue
            x0 = pos[i] + (j - 0.5) * 0.36
            ax.scatter(x0 + jit.uniform(-0.07, 0.07, len(v)), v, s=14, color=COLOR[arm],
                       marker="o" if arm == "baseline" else "D", edgecolor="#ffffff", linewidth=0.6, zorder=3,
                       label=ARM_NAME[arm] if i == 0 else None)
            ax.hlines(np.median(v), x0 - 0.13, x0 + 0.13, color="#1a1a1a", lw=1.4, zorder=4)
    ax.set_xticks(pos); ax.set_xticklabels(services)
    ax.set_ylabel("Покрытие строк, %"); ax.set_ylim(0, 102)
    ax.legend(frameon=False, loc="lower right")
    if fake: ax.set_title(tag.strip(), color="#b00020")
    fig.tight_layout(); fig.savefig(os.path.join(out, "fig_coverage.png")); plt.close(fig)

    # (3) доля прогонов, обнаруживших заложенный дефект, по глубине
    fig, ax = plt.subplots(figsize=(3.45, 2.1))
    ax.set_axisbelow(True)
    labels = {"shallow": "поверхностные", "medium": "средние", "deep": "глубокие"}
    depths = [d for d in ("shallow", "medium", "deep") if d in by_depth.index and not np.isnan(by_depth.loc[d, "rate_baseline"])]
    x = np.arange(len(depths))
    for j, arm in enumerate(("baseline", "llm")):
        vals = [by_depth.loc[d, f"rate_{arm}"] * 100 for d in depths]
        bars = ax.bar(x + (j - 0.5) * 0.38, vals, width=0.36, color=COLOR[arm], hatch=HATCH[arm],
                      edgecolor="#ffffff", lw=0.8, label=ARM_NAME[arm])
        for b_, v in zip(bars, vals):
            ax.text(b_.get_x() + b_.get_width() / 2, v + 2, f"{v:.0f}", ha="center", va="bottom", fontsize=6.5, color="#333333")
    ax.set_xticks(x); ax.set_xticklabels([labels[d] for d in depths])
    ax.set_ylabel("Обнаружено, % прогонов"); ax.set_ylim(0, 112)
    ax.legend(frameon=False, loc="upper right", ncol=2)
    if fake: ax.set_title(tag.strip(), color="#b00020")
    fig.tight_layout(); fig.savefig(os.path.join(out, "fig_bugs_by_depth.png")); plt.close(fig)

    # ---------------- сводка
    def clean(o):
        if isinstance(o, dict): return {k: clean(v) for k, v in o.items()}
        if isinstance(o, list): return [clean(v) for v in o]
        if isinstance(o, (np.floating, float)): return None if np.isnan(o) else float(o)
        if isinstance(o, (np.integer,)): return int(o)
        if isinstance(o, np.bool_): return bool(o)
        return o
    with open(os.path.join(out, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(clean(S), f, ensure_ascii=False, indent=1)

    L = []
    if fake:
        L += ["> **ВНИМАНИЕ: значения сгенерированы заглушкой, а не LLM. Эти числа проверяют только конвейер и НЕ могут использоваться в статье.**", ""]
    L += [f"# Итоги эксперимента ({args.run})", "",
          f"Прогонов: {S['n_trials']}; сервисов: {len(services)}; повторов на группу: {S['repeats_min']}–{S['repeats_max']}; "
          f"бюджет: {S['budget_s']} с; генератор значений: {', '.join(S['generator'])}.", "",
          "## Решения по гипотезам", "",
          "| Гипотеза | Результат | Решение |", "|---|---|---|",
          f"| H1: ≥ 30 % больше уникальных дефектов | IRR = {num(h1['irr'])}, 95 % ДИ [{num(h1['ci'][0])}; {num(h1['ci'][1])}], p {fmt_p(h1['p'])} ({h1['model']}) | {'подтверждена' if h1['supported'] else 'не подтверждена'} |",
          f"| H2: доля валидных ≥ 80 % | LLM: {pct(vl)} [{pct(cil[0])}; {pct(cil[1])}]; базовая: {pct(vb)} [{pct(cib[0])}; {pct(cib[1])}] | {'подтверждена' if S['H2']['supported'] else 'не подтверждена'} |",
          f"| H3: длиннее цепочки | медиана {num(S['H3']['median_llm'], 1)} vs {num(S['H3']['median_baseline'], 1)}; U = {num(u3, 0)}, p {fmt_p(p3)}, δ = {num(d3)} ({magnitude(d3)}) | {'подтверждена' if S['H3']['supported'] else 'не подтверждена'} |",
          "", "## Покрытие кода", ""]
    for col, title in (("cov_line", "строк"), ("cov_branch", "ветвей")):
        c = cov[col]
        L.append(f"- Покрытие {title}: медиана LLM {pct(c['median_llm'])}, базовая {pct(c['median_baseline'])}; "
                 f"разность с поправкой на сервис {num(c['diff_pp'], 1)} п.п. [{num(c['ci_pp'][0], 1)}; {num(c['ci_pp'][1], 1)}], p {fmt_p(c['p'])}; "
                 f"значимо лучше у LLM на {c['services_sig_llm_better']} из {len(services)} сервисов, у базовой — на {c['services_sig_baseline_better']}.")
    L += ["", "## По сервисам (медианы, δ Клиффа LLM vs базовая, p после поправки Бенджамини–Хохберга)", "",
          "| Метрика | Сервис | Базовая | LLM | δ | p_BH |", "|---|---|---|---|---|---|"]
    for _, r in per_svc.iterrows():
        f = (lambda v: pct(v)) if r.metric in ("cov_line", "cov_branch", "validity") else (lambda v: num(v, 1))
        L.append(f"| {r.metric_ru} | {r.service} | {f(r.median_baseline)} | {f(r.median_llm)} | {num(r.cliffs_delta)} | {fmt_p(r.p_bh, eq=False)} |")
    t = S["TTFB"]
    L += ["", "## Время до первого дефекта", "",
          f"- Медиана (Каплан–Мейер): LLM {num(t['median_llm_s'], 1) if t['median_llm_s'] is not None else 'не достигнута'} с, "
          f"базовая {num(t['median_baseline_s'], 1) if t['median_baseline_s'] is not None else 'не достигнута'} с; "
          f"цензурировано прогонов: LLM {t['censored_llm']}, базовая {t['censored_baseline']}.",
          f"- Стратифицированный лог-ранговый критерий: χ² = {num(chi2)}, p {fmt_p(plr)}.", "",
          "## Заложенные дефекты", "",
          f"Всего заложено {S['planted']['n']}; найдены хотя бы в одном прогоне: базовая — {S['planted']['found_ever_baseline']}, LLM — {S['planted']['found_ever_llm']}.", "",
          "| Дефект | Сервис | CWE | Глубина | Базовая, % прогонов | LLM, % прогонов |", "|---|---|---|---|---|---|"]
    for _, r in bugs_tab.iterrows():
        L.append(f"| {r.bug} | {r.service} | {r.cwe} | {r.depth} | {pct(r.rate_baseline, 0)} | {pct(r.rate_llm, 0)} |")
    L += ["", "## Незапланированные дефекты (найдены сверх разметки)", ""]
    if S["unplanned"]:
        for u in S["unplanned"]:
            L.append(f"- {u['service']}: {u['site']} — прогонов с находкой: базовая {u['runs_baseline']}, LLM {u['runs_llm']}")
    else:
        L.append("- нет")
    L += ["", "Рисунки: fig_km.png, fig_coverage.png, fig_bugs_by_depth.png. Таблицы: table_*.csv."]
    with open(os.path.join(out, "summary.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")
    print("\n".join(L[:20]))
    print(f"\nПолная сводка: {os.path.join(out, 'summary.md')}")


if __name__ == "__main__":
    main()
