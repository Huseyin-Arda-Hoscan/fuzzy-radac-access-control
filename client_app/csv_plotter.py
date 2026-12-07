#!/usr/bin/env python3
"""
Deney Alanı sonuç klasöründeki (*.csv) dosyalarını harici program (LibreOffice/Excel)
açmadan doğrudan istemci içerisindeki Matplotlib tuvaline çizen yardımcı modül.
"""
import csv
import math
import os
from collections import defaultdict

from matplotlib.figure import Figure

PALETTE = ["#DC2626", "#2563EB", "#0D9488", "#D97706", "#7C3AED", "#475569"]


def _to_float(val, default=0.0):
    try:
        return float(val)
    except (TypeError, ValueError):
        return default


def _group_by(rows, key):
    grouped = defaultdict(list)
    for row in rows:
        grouped[row.get(key, "Seri")].append(row)
    return grouped


def _style_ax(ax, title="", xlabel="", ylabel=""):
    if title:
        ax.set_title(title, fontsize=9.5, fontweight="bold", color="#0F2942")
    if xlabel:
        ax.set_xlabel(xlabel, fontsize=8.5)
    if ylabel:
        ax.set_ylabel(ylabel, fontsize=8.5)
    ax.tick_params(labelsize=8)
    ax.grid(True, linestyle=":", alpha=0.55)


def _plot_on_off(rows, fig: Figure):
    grouped = _group_by(rows, "variant")
    ax1 = fig.add_subplot(211)
    ax2 = fig.add_subplot(212)
    lines = []
    for idx, (variant, vrows) in enumerate(grouped.items()):
        xs = [_to_float(r.get("t_sec")) for r in vrows]
        ys = [_to_float(r.get("risk_score")) for r in vrows]
        col = PALETTE[idx % len(PALETTE)]
        ax1.plot(xs, ys, marker="o", markersize=3, linewidth=1.8, color=col, label=variant)
        cum, s = [], 0.0
        for r in vrows:
            s += _to_float(r.get("leaked"))
            cum.append(s)
        ax2.plot(xs, cum, linewidth=1.8, color=col, label=f"{variant} ({int(s)})")
        lines.append(f"{variant}: toplam sızan={int(s)}, maks ihlal={max(int(_to_float(r.get('violations'))) for r in vrows)}")

    last_rows = list(grouped.values())[-1]
    ax1.plot(
        [_to_float(r.get("t_sec")) for r in last_rows],
        [_to_float(r.get("threshold")) for r in last_rows],
        ":", color="#0F2942", linewidth=1.5, label="Karantina Eşiği",
    )
    _style_ax(ax1, "On-Off Saldırı Risk Evrimi", ylabel="Risk Skoru")
    _style_ax(ax2, "Kümülatif Sızan Port", xlabel="Adım / Zaman (sn)", ylabel="Sızan Port")
    ax1.legend(fontsize=7.5, loc="upper right")
    ax2.legend(fontsize=7.5, loc="upper left")
    return lines


def _plot_model_series(rows, cols, fig: Figure):
    grouped = _group_by(rows, "model")
    has_leaked = "leaked_cum" in cols
    ax1 = fig.add_subplot(211 if has_leaked else 111)
    ax2 = fig.add_subplot(212) if has_leaked else None
    lines = []
    for idx, (model, mrows) in enumerate(grouped.items()):
        xs = [_to_float(r.get("step"), i) for i, r in enumerate(mrows)]
        ys = [_to_float(r.get("risk_score")) for r in mrows]
        col = PALETTE[idx % len(PALETTE)]
        ax1.plot(xs, ys, marker="o", markersize=3, linewidth=1.8, color=col, label=model)
        if ax2 is not None:
            ls = [_to_float(r.get("leaked_cum")) for r in mrows]
            ax2.plot(xs, ls, linewidth=1.8, color=col, label=f"{model} (son={int(ls[-1])})")
            lines.append(f"{model}: maks risk={max(ys):.2f}, sızan={int(ls[-1])}")
        else:
            lines.append(f"{model}: son risk={ys[-1]:.2f}, maks risk={max(ys):.2f}")

    if "threshold" in cols:
        ref = list(grouped.values())[-1]
        ax1.plot(
            [_to_float(r.get("step"), i) for i, r in enumerate(ref)],
            [_to_float(r.get("threshold")) for r in ref],
            ":", color="#0F2942", linewidth=1.6, label="Dinamik Eşik",
        )
    _style_ax(ax1, "Modeller Arası Risk Skoru Karşılaştırması", ylabel="Risk Skoru")
    ax1.legend(fontsize=7.5, loc="best")
    if ax2 is not None:
        _style_ax(ax2, "Kümülatif Sızan Port", xlabel="Adım", ylabel="Sızan Port")
        ax2.legend(fontsize=7.5, loc="upper left")
    return lines


def _plot_iperf_isolation(rows, fig: Figure):
    xs = [_to_float(r.get("step"), i) for i, r in enumerate(rows)]
    good_mbps = [_to_float(r.get("good_kbps")) / 1000.0 for r in rows]
    bad_mbps = [_to_float(r.get("bad_kbps")) / 1000.0 for r in rows]
    ax = fig.add_subplot(111)
    ax.plot(xs, good_mbps, "o-", color="#15803D", linewidth=2.0, label="Masum IP (Mbps)")
    ax.plot(xs, bad_mbps, "s-", color="#DC2626", linewidth=2.0, label="Saldırgan IP (Mbps)")
    _style_ax(ax, "Çoklu Dinamik IP İzolasyonu (iperf3)", xlabel="Ölçüm Adımı", ylabel="Throughput (Mbps)")
    ax.legend(fontsize=8, loc="center right")
    avg_good = sum(good_mbps) / max(1, len(good_mbps))
    return [
        f"Masum IP ort={avg_good:.1f} Mbps, son={good_mbps[-1]:.1f} Mbps",
        f"Saldırgan IP başlangıç={bad_mbps[0]:.1f} Mbps -> son={bad_mbps[-1]:.1f} Mbps",
    ]


def _plot_multi_run_stats(rows, fig: Figure):
    grouped = _group_by(rows, "model")
    models = list(grouped.keys())
    means_leak, stds_leak, means_pdp = [], [], []
    lines = []
    for m in models:
        leaks = [_to_float(r.get("leaked_total")) for r in grouped[m]]
        pdps = [_to_float(r.get("mean_pdp_us")) for r in grouped[m]]
        ml = sum(leaks) / len(leaks)
        sl = math.sqrt(sum((v - ml) ** 2 for v in leaks) / max(1, len(leaks) - 1)) if len(leaks) > 1 else 0.0
        mp = sum(pdps) / len(pdps)
        means_leak.append(ml)
        stds_leak.append(sl)
        means_pdp.append(mp)
        lines.append(f"{m} (N={len(leaks)}): sızan={ml:.2f}±{sl:.2f}, PDP={mp:.2f} µs")

    ax1 = fig.add_subplot(121)
    ax2 = fig.add_subplot(122)
    bars1 = ax1.bar(models, means_leak, yerr=stds_leak, capsize=4, color=["#64748B", "#EA580C", "#16A34A"][: len(models)])
    ax2.bar(models, means_pdp, color=["#64748B", "#EA580C", "#16A34A"][: len(models)])
    for b, v in zip(bars1, means_leak):
        ax1.text(b.get_x() + b.get_width() / 2, v + 0.3, f"{v:.1f}", ha="center", fontsize=8)
    _style_ax(ax1, "N Tekrar: Sızan Port (Ort±SS)", ylabel="Sızan Port")
    _style_ax(ax2, "Ortalama PDP Süresi (µs)", ylabel="Mikrosaniye (µs)")
    for ax in (ax1, ax2):
        ax.tick_params(axis="x", labelsize=7.2, rotation=10)
    return lines


def _plot_confusion(rows, fig: Figure):
    grouped = _group_by(rows, "model")
    models = list(grouped.keys())
    accs, f1s, fprs = [], [], []
    last_cm = (0, 0, 0, 0)
    lines = []
    for m in models:
        mrows = grouped[m]
        tp = sum(1 for r in mrows if int(_to_float(r.get("y_true"))) == 1 and int(_to_float(r.get("y_pred"))) == 1)
        fp = sum(1 for r in mrows if int(_to_float(r.get("y_true"))) == 0 and int(_to_float(r.get("y_pred"))) == 1)
        tn = sum(1 for r in mrows if int(_to_float(r.get("y_true"))) == 0 and int(_to_float(r.get("y_pred"))) == 0)
        fn = sum(1 for r in mrows if int(_to_float(r.get("y_true"))) == 1 and int(_to_float(r.get("y_pred"))) == 0)
        acc = 100.0 * (tp + tn) / max(1, len(mrows))
        prec = 100.0 * tp / max(1, tp + fp)
        rec = 100.0 * tp / max(1, tp + fn)
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        fpr = 100.0 * fp / max(1, fp + tn)
        accs.append(acc)
        f1s.append(f1)
        fprs.append(fpr)
        last_cm = (tn, fp, fn, tp)
        lines.append(f"{m}: Acc=%{acc:.1f}, F1=%{f1:.1f}, FPR=%{fpr:.1f} (TP={tp}, FN={fn})")

    ax1 = fig.add_subplot(121)
    ax2 = fig.add_subplot(122)
    xs = list(range(len(models)))
    w = 0.28
    ax1.bar([x - w for x in xs], accs, width=w, label="Doğruluk %", color="#2563EB")
    ax1.bar(xs, f1s, width=w, label="F1 %", color="#0D9488")
    ax1.bar([x + w for x in xs], fprs, width=w, label="FPR %", color="#DC2626")
    ax1.set_xticks(xs)
    ax1.set_xticklabels(models, fontsize=7.5, rotation=10)
    ax1.legend(fontsize=7.5)
    _style_ax(ax1, "Oturum Sınıflandırma Performansı", ylabel="Oran (%)")

    tn, fp, fn, tp = last_cm
    mat = [[tn, fp], [fn, tp]]
    ax2.imshow(mat, cmap="Blues")
    for r_i in range(2):
        for c_i in range(2):
            ax2.text(c_i, r_i, str(mat[r_i][c_i]), ha="center", va="center",
                     color="white" if mat[r_i][c_i] > 20 else "#0F2942", fontsize=12, fontweight="bold")
    ax2.set_xticks([0, 1])
    ax2.set_xticklabels(["Tahmin: Meşru", "Tahmin: Saldırı"], fontsize=7.5)
    ax2.set_yticks([0, 1])
    ax2.set_yticklabels(["Gerçek: Meşru", "Gerçek: Saldırı"], fontsize=7.5)
    ax2.set_title(f"{models[-1]} Matrisi", fontsize=9.5, fontweight="bold", color="#0F2942")
    return lines


def _plot_ablation(rows, fig: Figure):
    variants = [r.get("variant", str(i)) for i, r in enumerate(rows)]
    f1s = [_to_float(r.get("F1")) for r in rows]
    onoff = [_to_float(r.get("OnOff_Coverage")) for r in rows]
    xs = list(range(len(variants)))
    ax = fig.add_subplot(111)
    w = 0.35
    ax.bar([x - w / 2 for x in xs], f1s, width=w, label="Genel F1-Score (%)", color="#1D5B9B")
    ax.bar([x + w / 2 for x in xs], onoff, width=w, label="On-Off Kapsama (%)", color="#1F8A70")
    ax.set_xticks(xs)
    ax.set_xticklabels(variants, fontsize=8)
    ax.legend(fontsize=8)
    _style_ax(ax, "Bileşen Ablasyon Analizi", ylabel="Oran (%)")
    return [f"{v}: Recall=%{_to_float(r.get('Recall')):.1f}, F1=%{_to_float(r.get('F1')):.1f}, OnOff=%{_to_float(r.get('OnOff_Coverage')):.1f}" for v, r in zip(variants, rows)]


def _plot_scalability(rows, fig: Figure):
    ips = [_to_float(r.get("num_ips")) for r in rows]
    loop_ms = [_to_float(r.get("pip_pdp_loop_ms")) for r in rows]
    pdp_ms = [_to_float(r.get("pdp_only_ms")) for r in rows]
    ax = fig.add_subplot(111)
    ax.plot(ips, loop_ms, "o-", color="#0D9488", linewidth=2.0, label="Tam PIP+PDP Döngüsü (ms)")
    ax.plot(ips, pdp_ms, "s-", color="#D97706", linewidth=2.0, label="Yalnız PDP (ms)")
    _style_ax(ax, "Gateway VM Çoklu-IP Ölçeklenebilirliği", xlabel="Eşzamanlı IP Sayısı", ylabel="Süre (ms)")
    ax.legend(fontsize=8)
    return [f"{int(ip)} IP: döngü={lp:.2f} ms, PDP={pd:.3f} ms, RAM={r.get('rss_mb')} MB" for ip, lp, pd, r in zip(ips, loop_ms, pdp_ms, rows)]


def _plot_github_datasets(rows, fig: Figure):
    grouped = _group_by(rows, "dataset")
    ds_names = list(grouped.keys())
    lines = []
    n_ds = min(6, len(ds_names))
    nrows = 2 if n_ds > 2 else 1
    ncols = (n_ds + nrows - 1) // nrows
    for idx, ds_name in enumerate(ds_names[:n_ds]):
        ax = fig.add_subplot(nrows, ncols, idx + 1)
        drows = grouped[ds_name]
        models = [r.get("model", str(i)) for i, r in enumerate(drows)]
        f1s = [_to_float(r.get("F1")) for r in drows]
        fprs = [_to_float(r.get("FPR")) for r in drows]
        onoffs = [_to_float(r.get("OnOff_Coverage")) for r in drows]
        xs = list(range(len(models)))
        w = 0.26
        ax.bar([x - w for x in xs], f1s, width=w, color="#1D5B9B", label="F1 %")
        ax.bar(xs, onoffs, width=w, color="#0D9488", label="On-Off %")
        ax.bar([x + w for x in xs], fprs, width=w, color="#DC2626", label="FPR %")
        ax.set_xticks(xs)
        ax.set_xticklabels([m.split("_", 1)[-1][:9] for m in models], fontsize=6.5, rotation=15)
        ax.set_ylim(0, 115)
        if idx == 0:
            ax.legend(fontsize=6.5)
        _style_ax(ax, f"{ds_name}", ylabel="Oran (%)" if idx % ncols == 0 else "")
        best = max(drows, key=lambda r: _to_float(r.get("F1")))
        lines.append(f"{ds_name} -> En İyi ({best.get('model')}): F1=%{_to_float(best.get('F1')):.1f}, FPR=%{_to_float(best.get('FPR')):.1f}, OnOff=%{_to_float(best.get('OnOff_Coverage')):.1f}")
    return lines


def _plot_ai_hybrid(rows, fig: Figure):
    bot_rows = [r for r in rows if r.get("phase") == "Evasive_Bot"]
    cal_rows = [r for r in rows if r.get("phase") == "Auto_Calibration"]
    ax1 = fig.add_subplot(121)
    ax2 = fig.add_subplot(122)
    lines = []

    grouped_bot = _group_by(bot_rows, "variant")
    v_names = list(grouped_bot.keys())
    blk_pcts = [_to_float(grouped_bot[v][-1].get("blocked_pct")) for v in v_names]
    bars = ax1.bar(v_names, blk_pcts, color=["#64748B", "#D97706", "#0D9488"][: len(v_names)])
    for b, val in zip(bars, blk_pcts):
        ax1.text(b.get_x() + b.get_width() / 2, val + 2, f"%{val:.1f}", ha="center", fontsize=8)
    ax1.set_ylim(0, 115)
    ax1.tick_params(axis="x", labelsize=7.2, rotation=10)
    _style_ax(ax1, "Gizli Bot Engelleme (%)", ylabel="Engelleme (%)")
    for v in v_names:
        last = grouped_bot[v][-1]
        lines.append(f"{v}: Gizli Bot Engel=%{_to_float(last.get('blocked_pct')):.1f}, PDP={_to_float(last.get('pdp_us')):.1f} µs")

    grouped_cal = _group_by(cal_rows, "variant")
    for idx, (c_name, crows) in enumerate(grouped_cal.items()):
        xs = [_to_float(r.get("step"), i + 1) for i, r in enumerate(crows)]
        ys = [_to_float(r.get("risk_score")) for r in crows]
        ax2.plot(xs, ys, "o-", linewidth=2.0, markersize=3.5, color=PALETTE[idx % len(PALETTE)], label=c_name)
        lines.append(f"{c_name}: Son Risk={ys[-1]:.1f}, Ölçek κ={crows[-1].get('scale_factor')}")
    ax2.legend(fontsize=7.2)
    _style_ax(ax2, "Oto-Kalibrasyon (Yüksek Yük)", xlabel="Adım", ylabel="Risk Skoru")
    return lines


def _plot_ids_ips_hybrid(rows, fig: Figure):
    variants = [r.get("variant", str(i)) for i, r in enumerate(rows)]
    loops = [_to_float(r.get("loop_ms")) for r in rows]
    rtts = [_to_float(r.get("http_rtt_ms")) for r in rows]
    l7s = [_to_float(r.get("l7_blocked_pct")) for r in rows]
    xs = list(range(len(variants)))
    ax1 = fig.add_subplot(121)
    ax2 = fig.add_subplot(122)
    w = 0.35
    ax1.bar([x - w / 2 for x in xs], loops, width=w, label="PIP+PDP Döngü (ms)", color="#2563EB")
    ax1.bar([x + w / 2 for x in xs], rtts, width=w, label="HTTP RTT (ms)", color="#D97706")
    ax1.set_xticks(xs)
    ax1.set_xticklabels(variants, fontsize=7.5, rotation=10)
    ax1.legend(fontsize=7.5)
    _style_ax(ax1, "Döngü & Ağ Gecikmesi (ms)", ylabel="Milisaniye (ms)")

    bars = ax2.bar(variants, l7s, color=["#64748B", "#EA580C", "#0D9488"][: len(variants)])
    for b, v in zip(bars, l7s):
        ax2.text(b.get_x() + b.get_width() / 2, v + 2, f"%{v:.0f}", ha="center", fontsize=8)
    ax2.set_ylim(0, 115)
    ax2.tick_params(axis="x", labelsize=7.5, rotation=10)
    _style_ax(ax2, "Katman-7 Saldırı Engelleme (%)", ylabel="Engelleme (%)")
    return [f"{v}: Döngü={lp:.2f} ms, RTT={rt:.2f} ms, L7={l7:.0f}%, RAM={r.get('ram_mb')} MB" for v, lp, rt, l7, r in zip(variants, loops, rtts, l7s, rows)]


def _plot_gateway_trace(rows, cols, fig: Figure):
    x_col = "elapsed_sec" if "elapsed_sec" in cols else ("step" if "step" in cols else None)
    xs = [_to_float(r.get(x_col), i) for i, r in enumerate(rows)] if x_col else list(range(len(rows)))
    rs = [_to_float(r.get("risk_score")) for r in rows]
    th_col = "dynamic_threshold" if "dynamic_threshold" in cols else ("threshold" if "threshold" in cols else None)
    ax = fig.add_subplot(111)
    ax.plot(xs, rs, "o-", markersize=3, color="#DC2626", linewidth=2.0, label="Risk Skoru")
    if th_col:
        ts = [_to_float(r.get(th_col)) for r in rows]
        ax.plot(xs, ts, "--", color="#1D5B9B", linewidth=1.6, label="Dinamik Eşik")
    _style_ax(ax, "Zaman Serisi Risk Skoru ve Karantina Eşiği", xlabel=x_col or "Adım", ylabel="Skor")
    ax.legend(fontsize=8)
    return [f"Kayıt sayısı={len(rows)}, min risk={min(rs):.2f}, maks risk={max(rs):.2f}, son kademe={rows[-1].get('tier', '-') }"]


def _plot_generic(rows, cols, fig: Figure):
    ax = fig.add_subplot(111)
    numeric_cols = []
    for c in cols:
        try:
            float(rows[0][c])
            numeric_cols.append(c)
        except (ValueError, TypeError):
            pass

    if len(numeric_cols) >= 2:
        x_col = numeric_cols[0]
        xs = [_to_float(r.get(x_col), i) for i, r in enumerate(rows)]
        for idx, yc in enumerate(numeric_cols[1:5]):
            ys = [_to_float(r.get(yc)) for r in rows]
            ax.plot(xs, ys, marker="o", markersize=3, linewidth=1.6, color=PALETTE[idx % len(PALETTE)], label=yc)
        _style_ax(ax, "CSV Veri Grafiği", xlabel=x_col, ylabel="Değer")
        ax.legend(fontsize=7.5)
    elif len(numeric_cols) == 1:
        yc = numeric_cols[0]
        ys = [_to_float(r.get(yc)) for r in rows]
        ax.plot(range(len(ys)), ys, "o-", color="#1D5B9B", label=yc)
        _style_ax(ax, f"{yc} Serisi", xlabel="Satır", ylabel=yc)
        ax.legend(fontsize=8)
    else:
        ax.text(0.5, 0.5, f"Sayısal sütun bulunamadı\n({len(rows)} satır)", ha="center", va="center")
        ax.set_axis_off()
    return [f"Toplam {len(rows)} satır, sütunlar: {', '.join(cols[:6])}"]


def plot_csv_to_figure(csv_path: str, fig: Figure) -> list[str]:
    """Verilen CSV dosyasını şemasına göre tanıyıp verilen Matplotlib Figure içine çizer."""
    fig.clear()
    with open(csv_path, encoding="utf-8", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        cols = list(reader.fieldnames or [])
        rows = list(reader)

    fname = os.path.basename(csv_path)
    if not rows or not cols:
        ax = fig.add_subplot(111)
        ax.text(0.5, 0.5, f"Boş CSV dosyası: {fname}", ha="center", va="center")
        ax.set_axis_off()
        return [f"{fname}: veri satırı bulunamadı."]

    colset = set(cols)
    if {"variant", "t_sec", "leaked"}.issubset(colset):
        lines = _plot_on_off(rows, fig)
    elif {"good_kbps", "bad_kbps"}.issubset(colset):
        lines = _plot_iperf_isolation(rows, fig)
    elif {"model", "run", "leaked_total"}.issubset(colset):
        lines = _plot_multi_run_stats(rows, fig)
    elif {"model", "y_true", "y_pred"}.issubset(colset):
        lines = _plot_confusion(rows, fig)
    elif {"variant", "OnOff_Coverage"}.issubset(colset):
        lines = _plot_ablation(rows, fig)
    elif {"num_ips", "pip_pdp_loop_ms"}.issubset(colset):
        lines = _plot_scalability(rows, fig)
    elif {"dataset", "model", "F1", "OnOff_Coverage"}.issubset(colset):
        lines = _plot_github_datasets(rows, fig)
    elif {"ai_score", "scale_factor", "blocked_pct"}.issubset(colset):
        lines = _plot_ai_hybrid(rows, fig)
    elif {"variant", "l7_blocked_pct"}.issubset(colset):
        lines = _plot_ids_ips_hybrid(rows, fig)
    elif "model" in colset and "risk_score" in colset:
        lines = _plot_model_series(rows, colset, fig)
    elif "risk_score" in colset:
        lines = _plot_gateway_trace(rows, colset, fig)
    else:
        lines = _plot_generic(rows, cols, fig)

    fig.suptitle(f"CSV Görselleştirme: {fname}", fontsize=9, fontweight="bold", color="#475569", y=0.99)
    fig.tight_layout(rect=[0, 0, 1, 0.94])
    return lines
