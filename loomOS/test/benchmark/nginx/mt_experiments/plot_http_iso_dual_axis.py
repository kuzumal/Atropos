#!/usr/bin/env python3
r"""
Dual-axis publication-quality plot for In-Memory HTTP Nginx Isolation (0..128 KB).
Left Y-axis (lines, linear scale): Latency (us/req) for Baseline, \sys, MPK, MMP (no flush), MMP (flush)
Right Y-axis (bars): Extra isolation overhead for \sys, MPK, MMP (no flush), MMP (flush)
No figure title (ready for LaTeX \caption).
Generates both:
  1) Relative Overhead (%) version: http_iso_latency_overhead_pct.{png,pdf}
  2) Absolute Overhead (us) version: http_iso_latency_overhead_us.{png,pdf}
"""

import argparse
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.ticker as mticker
import numpy as np

EXP_DIR = Path(__file__).resolve().parent
DATA_JSON = EXP_DIR / "fpga_http_iso_3arch_results.json"


def load_data(mpk_mode: str, mmp_flush_mode: str):
    raw = json.loads(DATA_JSON.read_text())
    maps = {
        arch: {(t["mode"], t["kb"]): t for t in raw[arch]["trials"]}
        for arch in ("v2", "mpk", "mmp")
    }
    sizes = [0, 1, 4, 16, 64, 128]

    # Latency series (us/req)
    lat = {
        "Baseline":       [maps["v2"][("BASELINE_OFF", kb)]["us_req"] for kb in sizes],
        r"\sys":          [maps["v2"][("SEG_UMODE", kb)]["us_req"] for kb in sizes],
        "MPK":            [maps["mpk"][(mpk_mode, kb)]["us_req"] for kb in sizes],
        "MMP (no flush)": [maps["mmp"][("MMP_PD_NOWRAP", kb)]["us_req"] for kb in sizes],
        "MMP (flush)":    [maps["mmp"][(mmp_flush_mode, kb)]["us_req"] for kb in sizes],
    }

    # Exact overhead vs each bitstream's own BASELINE_OFF
    def delta_us(arch, mode):
        return [
            maps[arch][(mode, kb)]["us_req"] - maps[arch][("BASELINE_OFF", kb)]["us_req"]
            for kb in sizes
        ]

    def delta_pct(arch, mode):
        return [
            100.0
            * (maps[arch][(mode, kb)]["us_req"] - maps[arch][("BASELINE_OFF", kb)]["us_req"])
            / maps[arch][("BASELINE_OFF", kb)]["us_req"]
            for kb in sizes
        ]

    ovh_us = {
        r"\sys":          delta_us("v2", "SEG_UMODE"),
        "MPK":            delta_us("mpk", mpk_mode),
        "MMP (no flush)": delta_us("mmp", "MMP_PD_NOWRAP"),
        "MMP (flush)":    delta_us("mmp", mmp_flush_mode),
    }
    ovh_pct = {
        r"\sys":          delta_pct("v2", "SEG_UMODE"),
        "MPK":            delta_pct("mpk", mpk_mode),
        "MMP (no flush)": delta_pct("mmp", "MMP_PD_NOWRAP"),
        "MMP (flush)":    delta_pct("mmp", mmp_flush_mode),
    }
    return sizes, lat, ovh_pct, ovh_us


def configure_style():
    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "font.size": 10.5,
        "axes.labelsize": 11.2,
        "xtick.labelsize": 10.5,
        "ytick.labelsize": 10.0,
        "legend.fontsize": 9.3,
        "axes.linewidth": 0.9,
        "xtick.direction": "out",
        "ytick.direction": "out",
        "pdf.fonttype": 42,
        "ps.fonttype": 42,
    })


def make_dual_axis_plot(sizes, lat, ovh, mode: str, out_stem: Path):
    """
    mode == "pct" : Right Y-axis is Relative Overhead (%)
    mode == "us"  : Right Y-axis is Absolute Overhead (us/req)
    """
    configure_style()
    fig, ax_lat = plt.subplots(figsize=(9.2, 4.75), dpi=300)
    ax_ovh = ax_lat.twinx()

    # Keep latency lines cleanly layered above overhead bars
    ax_ovh.set_zorder(1)
    ax_lat.set_zorder(2)
    ax_lat.patch.set_visible(False)

    x = np.arange(len(sizes), dtype=float)
    x_labels = [f"{kb} KB" for kb in sizes]

    # Colorblind-safe, high-contrast academic palette
    colors = {
        "Baseline":       "#1A1A1A",
        r"\sys":          "#0072B2",  # vivid blue
        "MPK":            "#CC444B",  # crimson/coral
        "MMP (no flush)": "#009E73",  # teal/green
        "MMP (flush)":    "#E69F00",  # amber/orange
    }
    bar_colors = {
        r"\sys":          "#6BAED6",
        "MPK":            "#E89397",
        "MMP (no flush)": "#66C2A4",
        "MMP (flush)":    "#FDBE6E",
    }
    bar_hatches = {
        r"\sys":          "",
        "MPK":            "..",
        "MMP (no flush)": "//",
        "MMP (flush)":    "\\\\",
    }

    # Exact user-requested order: \sys, MPK, MMP (no flush), MMP (flush)
    bar_order = [r"\sys", "MPK", "MMP (no flush)", "MMP (flush)"]
    n_bars = len(bar_order)
    bar_w = 0.18
    offsets = (np.arange(n_bars) - (n_bars - 1) / 2.0) * bar_w

    max_bar = max(max(max(v, 0.0) for v in ovh[k]) for k in bar_order)
    if mode == "pct":
        ovh_ymax = 46.0 if max_bar <= 42 else max_bar * 1.22
    else:
        ovh_ymax = 32.0 if max_bar <= 28 else max_bar * 1.22

    lat_ymin, lat_ymax = 10.0, 4200.0
    log_ymin, log_ymax = np.log10(lat_ymin), np.log10(lat_ymax)
    lat_min_curve = np.minimum.reduce([np.array(lat[m]) for m in ("Baseline", r"\sys", "MPK", "MMP (no flush)", "MMP (flush)")])
    lat_max_curve = np.maximum.reduce([np.array(lat[m]) for m in ("Baseline", r"\sys", "MPK", "MMP (no flush)", "MMP (flush)")])

    bar_handles = []
    for idx, name in enumerate(bar_order):
        vals_raw = ovh[name]
        # Clamp tiny negative noise (<0.0 within measurement noise) to 0 for overhead bar display
        vals_plot = [max(v, 0.0) for v in vals_raw]
        bars = ax_ovh.bar(
            x + offsets[idx],
            vals_plot,
            width=bar_w * 0.88,
            color=bar_colors[name],
            edgecolor=colors[name],
            linewidth=0.85,
            hatch=bar_hatches[name],
            alpha=0.76,
            label=name,
            zorder=1,
        )
        bar_handles.append(bars)

        # Clean numeric labels above bars (with log-scale line-clearance check)
        for k, (b, v_raw, v_p) in enumerate(zip(bars, vals_raw, vals_plot)):
            if mode == "pct":
                if v_raw <= 0.0:
                    txt = "~0%"
                elif v_p >= 10.0:
                    txt = f"{v_p:.1f}%"
                elif v_p >= 1.0:
                    txt = f"{v_p:.1f}%"
                else:
                    txt = f"{v_p:.2f}%"
            else:
                if v_raw <= 0.0:
                    txt = "~0"
                elif v_p >= 10.0:
                    txt = f"{v_p:.1f}"
                elif v_p >= 0.1:
                    txt = f"{v_p:.1f}"
                else:
                    txt = f"{v_p:.2f}"

            bx = b.get_x() + b.get_width() / 2.0
            y_lbl = v_p + ovh_ymax * 0.018

            # Only check line clearance inside the plotted x-range [x[0], x[-1]]
            if (x[0] - 0.03) <= bx <= (x[-1] + 0.03):
                lo_lat = float(np.interp(bx, x, lat_min_curve))
                hi_lat = float(np.interp(bx, x, lat_max_curve))
                band_lo = ((np.log10(lo_lat) - log_ymin) / (log_ymax - log_ymin)) * ovh_ymax
                band_hi = ((np.log10(hi_lat) - log_ymin) / (log_ymax - log_ymin)) * ovh_ymax
                lbl_height = ovh_ymax * 0.145
                if (y_lbl < band_hi + ovh_ymax * 0.03) and (y_lbl + lbl_height > band_lo - ovh_ymax * 0.03):
                    if v_p + lbl_height + ovh_ymax * 0.04 < band_lo:
                        pass
                    else:
                        y_lbl = max(y_lbl, band_hi + ovh_ymax * 0.035)

            ax_ovh.text(
                bx,
                y_lbl,
                txt,
                ha="center",
                va="bottom",
                fontsize=7.3,
                color=colors[name],
                fontweight="bold" if name in (r"\sys", "MMP (flush)") else "normal",
                rotation=90,
                bbox=dict(boxstyle="round,pad=0.05", fc="white", ec="none", alpha=0.80),
                zorder=5,
            )

    # --- Left Y-axis: Lines (Linear Latency in us/req) ---
    line_specs = [
        ("MMP (flush)",    dict(color=colors["MMP (flush)"],    linestyle="-",  marker="v", markersize=6.0, linewidth=2.2, zorder=8)),
        ("MMP (no flush)", dict(color=colors["MMP (no flush)"], linestyle="-.", marker="^", markersize=5.8, linewidth=2.0, zorder=9)),
        (r"\sys",          dict(color=colors[r"\sys"],          linestyle="-",  marker="o", markersize=6.4, linewidth=2.6, zorder=10)),
        ("MPK",            dict(color=colors["MPK"],            linestyle=":",  marker="D", markersize=5.2, linewidth=2.0, zorder=11)),
        ("Baseline",       dict(color=colors["Baseline"],       linestyle=(0, (3.2, 2.2)), marker="s", markersize=4.0, linewidth=1.4, zorder=12)),
    ]

    line_map = {}
    for name, kw in line_specs:
        (ln,) = ax_lat.plot(
            x, lat[name],
            label=name,
            markeredgecolor="white",
            markeredgewidth=0.55,
            **kw,
        )
        line_map[name] = ln

    legend_line_order = ["Baseline", r"\sys", "MPK", "MMP (no flush)", "MMP (flush)"]
    line_handles = [line_map[k] for k in legend_line_order]

    # Left Y-axis: LOG scale
    ax_lat.set_yscale("log")
    ax_lat.set_ylim(lat_ymin, lat_ymax)
    ax_lat.set_yticks([10, 20, 50, 100, 200, 500, 1000, 2000])
    ax_lat.yaxis.set_major_formatter(mticker.FuncFormatter(lambda v, _: f"{int(v):,}" if v >= 1 else f"{v:g}"))
    ax_lat.grid(axis="y", linestyle=":", linewidth=0.7, color="#CCCCCC", zorder=0)

    # Right Y-axis: Linear Extra Overhead
    ax_ovh.set_ylim(0, ovh_ymax)
    if mode == "pct":
        if ovh_ymax <= 50:
            ax_ovh.set_yticks([0, 10, 20, 30, 40])
        ax_ovh.set_ylabel("Extra Isolation Overhead vs. Baseline (%)", fontsize=11.0, fontweight="semibold", color="#333333")
    else:
        if ovh_ymax <= 35:
            ax_ovh.set_yticks([0, 5, 10, 15, 20, 25, 30])
        ax_ovh.set_ylabel("Extra Isolation Overhead vs. Baseline (μs / req)", fontsize=11.0, fontweight="semibold", color="#333333")

    ax_lat.set_xticks(x)
    ax_lat.set_xticklabels(x_labels, fontweight="medium")
    ax_lat.set_xlim(-0.55, len(sizes) - 0.45)
    ax_lat.set_xlabel("HTTP Response Payload Size", fontsize=11.5, fontweight="semibold")
    ax_lat.set_ylabel("Per-Request Latency (μs, log scale)", fontsize=11.0, fontweight="semibold", color="#111111")

    ax_lat.spines["top"].set_visible(False)
    ax_ovh.spines["top"].set_visible(False)

    # NO TITLE! Place clean legends at top (lines) and open upper-center/left (bars)
    leg_lines = ax_lat.legend(
        handles=line_handles,
        labels=legend_line_order,
        title="Latency (Lines, Left Y)",
        title_fontsize=8.9,
        loc="upper center",
        bbox_to_anchor=(0.50, 1.16),
        ncol=5,
        frameon=False,
        handlelength=2.2,
        columnspacing=1.25,
        handletextpad=0.45,
    )
    leg_lines.get_title().set_fontweight("semibold")

    bar_box_x = 0.44 if mode == "pct" else 0.36
    leg_bars = ax_ovh.legend(
        handles=bar_handles,
        labels=bar_order,
        title="Extra Overhead (Bars, Right Y)",
        title_fontsize=8.8,
        loc="upper center",
        bbox_to_anchor=(bar_box_x, 0.96),
        ncol=2,
        frameon=True,
        facecolor="white",
        edgecolor="#CCCCCC",
        framealpha=0.95,
        handlelength=1.5,
        columnspacing=1.0,
        handletextpad=0.4,
    )
    leg_bars.get_title().set_fontweight("semibold")

    fig.tight_layout()
    for ext in ("png", "pdf"):
        out_path = out_stem.with_suffix(f".{ext}")
        fig.savefig(out_path, dpi=300, bbox_inches="tight")
        print(f"Saved: {out_path}")
    plt.close(fig)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--mpk-mode",
        default="MPK_STATIC",
        choices=["MPK_STATIC", "MPK_DYNAMIC"],
        help="Which MPK mode to plot as 'MPK' (default: MPK_STATIC)",
    )
    parser.add_argument(
        "--mmp-flush-mode",
        default="MMP_PD_P256_32C",
        choices=["MMP_PD_P256_32C", "MMP_REUSE", "MMP_PD_P256_8C", "MMP_FRESH_P256_8C"],
        help="Which MMP flush mode to plot as 'MMP (flush)'",
    )
    args = parser.parse_args()

    sizes, lat, ovh_pct, ovh_us = load_data(args.mpk_mode, args.mmp_flush_mode)
    make_dual_axis_plot(sizes, lat, ovh_pct, "pct", EXP_DIR / "http_iso_latency_overhead_pct")
    make_dual_axis_plot(sizes, lat, ovh_us,  "us",  EXP_DIR / "http_iso_latency_overhead_us")


if __name__ == "__main__":
    main()
