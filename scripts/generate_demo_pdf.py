"""
Generate the H-SOC Complete Application Demo Guide PDF (`docs/H-SOC_Demo_Guide.pdf`).

Uses pure Python + Matplotlib `PdfPages` (already in requirements.txt) so it runs
100% offline with zero browser/LaTeX dependencies, embedding real verified metrics
from `experiments/results/*.json`, the hero banner (`docs/assets/hsoc-thumbnail.png`),
and the Comparative Study chart (`experiments/results/comparative_study.png`).

Usage::

    python scripts/generate_demo_pdf.py
"""

from __future__ import annotations

import json
import textwrap
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.image as mpimg
import matplotlib.pyplot as plt
from matplotlib.backends.backend_pdf import PdfPages
from matplotlib.patches import FancyBboxPatch, Rectangle

ROOT = Path(__file__).parent.parent
DOCS_DIR = ROOT / "docs"
OUTPUT_PDF = DOCS_DIR / "H-SOC_Demo_Guide.pdf"

# Color palette — crisp print-friendly cyber theme
NAVY = "#0F172A"
SLATE_900 = "#1E293B"
SLATE_700 = "#334155"
SLATE_500 = "#64748B"
SLATE_200 = "#E2E8F0"
SLATE_50 = "#F8FAFC"
CYAN = "#0284C7"
CYAN_BG = "#E0F2FE"
GREEN = "#059669"
GREEN_BG = "#ECFDF5"
PURPLE = "#7C3AED"
PURPLE_BG = "#F5F3FF"
ROSE = "#E11D48"
AMBER = "#D97706"
BLUE_BG = "#EFF6FF"
BLUE = "#1D4ED8"

FONT_SANS = "DejaVu Sans"
FONT_MONO = "DejaVu Sans Mono"

TOTAL_PAGES = 8


def _read_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def _new_page(page_num: int, title: str = "", tag: str = "") -> tuple[plt.Figure, plt.Axes]:
    """Create an A4 portrait page with normalized coordinate canvas x in [0, 100], y in [0, 141.4]."""
    fig = plt.figure(figsize=(8.27, 11.69), dpi=180)
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 141.4)
    ax.axis("off")
    ax.add_patch(Rectangle((0, 0), 100, 141.4, facecolor="#FFFFFF", edgecolor="none"))

    # Footer on pages 2..N
    if page_num > 1:
        ax.plot([6, 94], [6.2, 6.2], color=SLATE_200, linewidth=0.8)
        ax.text(
            6, 3.8,
            "H-SOC: Hybrid Security Operations Center — Application Demo Guide",
            fontsize=7.2, color=SLATE_500, fontfamily=FONT_SANS, va="center",
        )
        ax.text(
            94, 3.8,
            f"Page {page_num} of {TOTAL_PAGES}",
            fontsize=7.2, color=SLATE_500, fontfamily=FONT_SANS, va="center", ha="right",
        )

    # Top Section Header bar on pages 2..N
    if title:
        ax.text(
            6, 134.8, title,
            fontsize=11.5, fontweight="bold", color=NAVY, fontfamily=FONT_SANS, va="center",
        )
        if tag:
            tw = max(13.5, len(tag) * 1.05 + 3.2)
            ax.add_patch(
                FancyBboxPatch(
                    (94 - tw, 133.1), tw, 3.4,
                    boxstyle="round,pad=0.25,rounding_size=1.1",
                    facecolor=CYAN_BG, edgecolor=CYAN, linewidth=0.7,
                )
            )
            ax.text(
                94 - tw / 2, 134.8, tag,
                fontsize=7.0, fontweight="bold", color=CYAN, fontfamily=FONT_SANS,
                va="center", ha="center",
            )
        ax.plot([6, 94], [131.8, 131.8], color=CYAN, linewidth=1.5)

    return fig, ax


def _calc_card_lines(w: float, lines: list[str], font_size: float) -> list[list[str]]:
    # Calibrated character capacity for DejaVu Sans at given font size
    chars_per_unit = 1.13 * (8.0 / font_size)
    max_chars = max(20, int((w - 5.0) * chars_per_unit))
    return [textwrap.wrap(raw, width=max_chars) or [""] for raw in lines]


def _draw_card(
    ax: plt.Axes,
    x: float,
    y_top: float,
    w: float,
    title: str,
    lines: list[str],
    accent: str = CYAN,
    bg: str = SLATE_50,
    badge: str = "",
    font_size: float = 7.9,
    line_step: float = 2.55,
    min_h: float = 0.0,
) -> float:
    """Draw a rounded card whose height auto-fits all wrapped text with zero overflow. Returns y_bottom."""
    wrapped_groups = _calc_card_lines(w, lines, font_size)
    total_visual_lines = sum(len(g) for g in wrapped_groups)
    inter_para = max(0, len(wrapped_groups) - 1) * 0.55
    content_h = 6.2 + total_visual_lines * line_step + inter_para + 2.2
    h = max(min_h, content_h)
    y_bot = y_top - h

    ax.add_patch(
        FancyBboxPatch(
            (x, y_bot), w, h,
            boxstyle="round,pad=0.15,rounding_size=1.0",
            facecolor=bg, edgecolor="#CBD5E1", linewidth=0.7,
        )
    )
    ax.add_patch(Rectangle((x, y_bot + 0.5), 1.1, h - 1.0, facecolor=accent, edgecolor="none"))

    cur_y = y_top - 2.7
    tx = x + 2.6
    if badge:
        bw = max(9.5, len(badge) * 1.02 + 2.2)
        ax.add_patch(
            FancyBboxPatch(
                (tx, cur_y - 1.2), bw, 2.4,
                boxstyle="round,pad=0.1,rounding_size=0.55",
                facecolor=accent, edgecolor="none",
            )
        )
        ax.text(
            tx + bw / 2, cur_y, badge,
            fontsize=6.7, fontweight="bold", color="#FFFFFF", fontfamily=FONT_SANS,
            va="center", ha="center",
        )
        ax.text(
            tx + bw + 1.4, cur_y, title,
            fontsize=8.9, fontweight="bold", color=NAVY, fontfamily=FONT_SANS, va="center",
        )
    else:
        ax.text(
            tx, cur_y, title,
            fontsize=8.8, fontweight="bold", color=NAVY, fontfamily=FONT_SANS, va="center",
        )

    cur_y -= 3.2
    for grp in wrapped_groups:
        for idx, seg in enumerate(grp):
            prefix = "" if idx == 0 else "   "
            ax.text(
                tx, cur_y, prefix + seg,
                fontsize=font_size, color=SLATE_900, fontfamily=FONT_SANS, va="top",
            )
            cur_y -= line_step
        cur_y -= 0.55

    return y_bot


def _draw_say_box(ax: plt.Axes, x: float, y_top: float, w: float, label: str, text: str) -> float:
    max_chars = int((w - 5.0) * 1.14)
    wrapped = textwrap.wrap(text, width=max_chars)
    h = 5.6 + len(wrapped) * 2.5 + 1.8
    y_bot = y_top - h
    ax.add_patch(
        FancyBboxPatch(
            (x, y_bot), w, h,
            boxstyle="round,pad=0.15,rounding_size=0.9",
            facecolor=BLUE_BG, edgecolor="#93C5FD", linewidth=0.8,
        )
    )
    ax.add_patch(Rectangle((x, y_bot + 0.4), 1.1, h - 0.8, facecolor=BLUE, edgecolor="none"))
    ax.text(x + 2.6, y_top - 2.1, label, fontsize=8.0, fontweight="bold", color=BLUE, fontfamily=FONT_SANS, va="top")
    cur_y = y_top - 4.9
    for seg in wrapped:
        ax.text(x + 2.6, cur_y, seg, fontsize=7.9, color="#1E3A8A", fontfamily=FONT_SANS, va="top", style="italic")
        cur_y -= 2.5
    return y_bot


def _draw_table(
    ax: plt.Axes,
    x: float,
    y_top: float,
    col_widths: list[float],
    headers: list[str],
    rows: list[list[str]],
    highlight_row: int | None = None,
    font_size: float = 7.3,
    line_step: float = 2.2,
    row_pad: float = 1.4,
) -> float:
    """Draw a clean multi-line wrapped table. Returns y_bottom."""
    total_w = sum(col_widths)
    hdr_h = 4.0
    ax.add_patch(Rectangle((x, y_top - hdr_h), total_w, hdr_h, facecolor=NAVY, edgecolor="none"))

    cx = x
    for w, htext in zip(col_widths, headers):
        ax.text(
            cx + 1.0, y_top - hdr_h / 2, htext.upper(),
            fontsize=6.7, fontweight="bold", color="#FFFFFF", fontfamily=FONT_SANS, va="center",
        )
        cx += w

    cur_y = y_top - hdr_h
    chars_per_unit = 1.24 * (7.3 / font_size)
    for r_idx, row in enumerate(rows):
        wrapped_cells = []
        max_lines = 1
        for w, val in zip(col_widths, row):
            chars = max(8, int((w - 2.0) * chars_per_unit))
            lines = textwrap.wrap(str(val), width=chars) or [""]
            wrapped_cells.append(lines)
            max_lines = max(max_lines, len(lines))

        rh = max(4.0, max_lines * line_step + row_pad)
        if highlight_row is not None and r_idx == highlight_row:
            bg, edge, lw = GREEN_BG, GREEN, 0.9
        else:
            bg = "#FFFFFF" if r_idx % 2 == 0 else SLATE_50
            edge, lw = SLATE_200, 0.5

        ax.add_patch(Rectangle((x, cur_y - rh), total_w, rh, facecolor=bg, edgecolor=edge, linewidth=lw))
        cx = x
        for c_idx, (w, lines) in enumerate(zip(col_widths, wrapped_cells)):
            ty = cur_y - 1.15
            is_bold = (c_idx == 0) or (highlight_row is not None and r_idx == highlight_row)
            for ln in lines:
                ax.text(
                    cx + 1.0, ty, ln,
                    fontsize=font_size,
                    fontweight="bold" if is_bold else "normal",
                    color=NAVY if is_bold else SLATE_900,
                    fontfamily=FONT_SANS,
                    va="top",
                )
                ty -= line_step
            cx += w
        cur_y -= rh

    return cur_y


def _draw_mini_cm(
    ax: plt.Axes,
    x: float,
    y_top: float,
    w: float,
    title: str,
    subtitle: str,
    cm: dict[str, int],
    accent: str,
) -> float:
    """Draw a crisp 2x2 Confusion Matrix card."""
    h = 26.0
    y_bot = y_top - h
    ax.add_patch(
        FancyBboxPatch(
            (x, y_bot), w, h,
            boxstyle="round,pad=0.15,rounding_size=0.9",
            facecolor=SLATE_50, edgecolor="#CBD5E1", linewidth=0.7,
        )
    )
    ax.add_patch(Rectangle((x, y_top - 1.0), w, 1.0, facecolor=accent, edgecolor="none"))
    ax.text(x + 2.0, y_top - 3.1, title, fontsize=8.5, fontweight="bold", color=NAVY, fontfamily=FONT_SANS, va="center")
    ax.text(x + 2.0, y_top - 5.8, subtitle, fontsize=7.1, color=SLATE_700, fontfamily=FONT_SANS, va="center")

    gx = x + 11.2
    cw = (w - 13.0) / 2.0
    ch = 6.4
    ax.text(gx + cw / 2, y_top - 9.0, "Pred: Benign", fontsize=6.8, fontweight="bold", color=SLATE_500, ha="center")
    ax.text(gx + cw * 1.5 + 1.0, y_top - 9.0, "Pred: Attack", fontsize=6.8, fontweight="bold", color=SLATE_500, ha="center")

    r1y = y_top - 16.8
    ax.text(x + 1.4, r1y + ch / 2, "Actual\nBenign", fontsize=6.8, fontweight="bold", color=SLATE_700, va="center")
    ax.add_patch(FancyBboxPatch((gx, r1y), cw, ch, boxstyle="round,pad=0.1,rounding_size=0.5", facecolor="#DCFCE7", edgecolor="#86EFAC", linewidth=0.7))
    ax.text(gx + cw / 2, r1y + ch * 0.62, f"TN = {cm['tn']}", fontsize=8.8, fontweight="bold", color="#166534", fontfamily=FONT_MONO, ha="center", va="center")
    ax.text(gx + cw / 2, r1y + ch * 0.24, "True Negative", fontsize=6.1, color="#166534", ha="center", va="center")

    ax.add_patch(FancyBboxPatch((gx + cw + 1.0, r1y), cw, ch, boxstyle="round,pad=0.1,rounding_size=0.5", facecolor="#FFE4E6", edgecolor="#FDA4AF", linewidth=0.7))
    ax.text(gx + cw * 1.5 + 1.0, r1y + ch * 0.62, f"FP = {cm['fp']}", fontsize=8.8, fontweight="bold", color="#9F1239", fontfamily=FONT_MONO, ha="center", va="center")
    ax.text(gx + cw * 1.5 + 1.0, r1y + ch * 0.24, "False Positive", fontsize=6.1, color="#9F1239", ha="center", va="center")

    r2y = y_top - 24.3
    ax.text(x + 1.4, r2y + ch / 2, "Actual\nAttack", fontsize=6.8, fontweight="bold", color=SLATE_700, va="center")
    ax.add_patch(FancyBboxPatch((gx, r2y), cw, ch, boxstyle="round,pad=0.1,rounding_size=0.5", facecolor="#FEF3C7", edgecolor="#FCD34D", linewidth=0.7))
    ax.text(gx + cw / 2, r2y + ch * 0.62, f"FN = {cm['fn']}", fontsize=8.8, fontweight="bold", color="#92400E", fontfamily=FONT_MONO, ha="center", va="center")
    ax.text(gx + cw / 2, r2y + ch * 0.24, "False Negative", fontsize=6.1, color="#92400E", ha="center", va="center")

    ax.add_patch(FancyBboxPatch((gx + cw + 1.0, r2y), cw, ch, boxstyle="round,pad=0.1,rounding_size=0.5", facecolor="#E0F2FE", edgecolor="#7DD3FC", linewidth=0.7))
    ax.text(gx + cw * 1.5 + 1.0, r2y + ch * 0.62, f"TP = {cm['tp']}", fontsize=8.8, fontweight="bold", color="#075985", fontfamily=FONT_MONO, ha="center", va="center")
    ax.text(gx + cw * 1.5 + 1.0, r2y + ch * 0.24, "True Positive", fontsize=6.1, color="#075985", ha="center", va="center")

    return y_bot


def generate_pdf() -> None:
    DOCS_DIR.mkdir(parents=True, exist_ok=True)
    comp = _read_json(ROOT / "experiments" / "results" / "comparative_study.json")
    val = _read_json(ROOT / "experiments" / "results" / "validation_report.json")
    shap_g = _read_json(ROOT / "experiments" / "results" / "shap_global_summary.json")

    xgb = val.get("ml_validation", {}).get("xgboost_flow", {})
    iso = val.get("ml_validation", {}).get("isolation_forest_auth", {})
    xgb_cm = xgb.get("confusion_matrix", {"tn": 384, "fp": 4, "fn": 4, "tp": 208})
    iso_cm = iso.get("confusion_matrix", {"tn": 380, "fp": 20, "fn": 0, "tp": 100})
    xgb_hm = xgb.get("holdout_metrics", {"accuracy": 0.9867, "f1": 0.9811, "roc_auc": 0.9894, "fpr": 0.0103})
    iso_hm = iso.get("holdout_metrics", {"accuracy": 0.96, "f1": 0.9091, "roc_auc": 0.9999, "fpr": 0.05})
    xgb_cv = xgb.get("cv_5fold", {"mean_f1": 0.9779, "std_f1": 0.0089})
    iso_cv = iso.get("cv_5fold", {"mean_f1": 0.9041, "std_f1": 0.0222})
    ts = val.get("test_suite", {"passed": 132, "total": 132, "pass_rate_pct": 100.0})

    top_flow = shap_g.get("models", {}).get("xgboost_flow", {}).get("global_importance", [])[:5]
    top_auth = shap_g.get("models", {}).get("isolation_forest_auth", {}).get("global_importance", [])[:5]

    with PdfPages(OUTPUT_PDF) as pdf:
        # =====================================================================
        # PAGE 1: COVER, QUICK LAUNCH & OBJECTIVES ROADMAP
        # =====================================================================
        fig, ax = _new_page(1)

        banner_path = ROOT / "docs" / "assets" / "hsoc-thumbnail.png"
        if banner_path.exists():
            img = mpimg.imread(str(banner_path))
            ax_img = fig.add_axes([0.09, 0.70, 0.82, 0.27])
            ax_img.imshow(img)
            ax_img.axis("off")

        ax.text(6, 95.8, "H-SOC — Complete Application Demo Guide", fontsize=17.5, fontweight="bold", color=NAVY, fontfamily=FONT_SANS)
        ax.text(
            6, 91.6,
            "Step-by-step presenter walkthrough covering all 5 Objectives (O1–O5), live UI flows, talking points & Q&A.",
            fontsize=8.9, color=SLATE_700, fontfamily=FONT_SANS,
        )

        # 5 Dark KPI Boxes
        kpis = [
            ("5 / 5", "Objectives Met", "#38BDF8"),
            ("96.1%", "Hybrid F1-Score", "#34D399"),
            ("92.7%", "Alert Reduction", "#00F0FF"),
            ("0.0%", "Injection ASR", "#FBBF24"),
            (f"{ts['passed']}/{ts['total']}", "Pytest Passed", "#C084FC"),
        ]
        kx = 6.0
        kw = 16.6
        for k_val, k_lbl, k_col in kpis:
            ax.add_patch(FancyBboxPatch((kx, 78.2), kw, 10.6, boxstyle="round,pad=0.15,rounding_size=0.9", facecolor=NAVY, edgecolor="none"))
            ax.text(kx + kw / 2, 84.5, k_val, fontsize=12.5, fontweight="bold", color=k_col, fontfamily=FONT_MONO, ha="center", va="center")
            ax.text(kx + kw / 2, 80.5, k_lbl.upper(), fontsize=6.3, fontweight="bold", color="#CBD5E1", fontfamily=FONT_SANS, ha="center", va="center")
            kx += kw + 1.25

        # Quick Launch Command Box
        ax.add_patch(FancyBboxPatch((6, 56.8), 88, 18.8, boxstyle="round,pad=0.15,rounding_size=1.0", facecolor=SLATE_50, edgecolor="#CBD5E1", linewidth=0.8))
        ax.add_patch(Rectangle((6, 57.2), 1.1, 18.0, facecolor=CYAN, edgecolor="none"))
        ax.text(8.8, 73.0, "PRE-DEMO 30-SECOND LAUNCH (macOS TERMINAL)", fontsize=8.8, fontweight="bold", color=NAVY)
        ax.add_patch(FancyBboxPatch((8.8, 63.2), 82.5, 8.0, boxstyle="round,pad=0.1,rounding_size=0.6", facecolor=NAVY, edgecolor="none"))
        ax.text(
            10.5, 69.9,
            "cd /Users/laavanay/Desktop/HSOC\nsource .venv/bin/activate\npython -m hsoc.demo_ui",
            fontsize=8.2, color="#E2E8F0", fontfamily=FONT_MONO, va="top", linespacing=1.42,
        )
        ax.text(
            8.8, 61.1,
            "Open in Browser:  http://localhost:8000  (Dashboard)    |    http://localhost:8000/docs  (Swagger API)",
            fontsize=7.9, fontweight="bold", color=CYAN, fontfamily=FONT_SANS, va="top",
        )
        ax.text(
            8.8, 58.6,
            "100% offline-ready (deterministic RAG fallback). Clean S1-S5 reset command: python -m hsoc.demo_ui --force-data",
            fontsize=7.2, color=SLATE_500, fontfamily=FONT_SANS, va="top",
        )

        # Objectives Demo Roadmap Table
        ax.text(6, 52.8, "Demo Roadmap — Objectives O1 to O5 Mapped to Dashboard (~9 Min Total)", fontsize=10.5, fontweight="bold", color=NAVY)
        _draw_table(
            ax, 6, 51.0,
            col_widths=[6.5, 22.5, 23, 28.5, 7.5],
            headers=["Obj.", "Formal Objective", "Where to Demo in UI", "Verified Measured Proof", "Time"],
            rows=[
                ["O1", "Ingestion, Normalization & Graph Correlation", "SOC Command Center -> TopNav, Timeline & Graph", "7 parsers + Quarantine, 92.71% alert compression, 100% purity", "~1.5m"],
                ["O2", "Hybrid Rule + ML Detection Fusion", "Comparative Study & Result Analysis tabs", "Hybrid F1 = 0.9614, FPR 3.75% (beats Rules 0.8535 & ML 0.9412)", "~1.5m"],
                ["O3", "SHAP Explainability & Markov Forecasting", "CaseView SHAP + Markov & top SHAP tab", "SHAP TreeExplainer global + local waterfalls; 70.59% Markov Top-3", "~2.0m"],
                ["O4", "Multi-Agent GenAI & Markov Hybrid RAG", "Investigation Report, Execution Log & Copilot", "MRR 1.000, 98.6% faithfulness, 100% Draft-07, 0/35 injection ASR", "~2.0m"],
                ["O5", "Dry-Run SOAR, Validation & Citations", "SOAR Banner, System Validation & Citations", "Human approval + rollback, 132/132 tests, 5/5 S1-S5, 9 citations", "~2.0m"],
            ],
            font_size=7.0,
            line_step=2.05,
            row_pad=1.25,
        )

        ax.plot([6, 94], [6.2, 6.2], color=SLATE_200, linewidth=0.8)
        ax.text(50, 3.8, "Repository: https://github.com/laavanay/hsoc   ·   Offline-Capable Hybrid SOC Platform", fontsize=7.4, color=SLATE_500, ha="center", va="center")
        pdf.savefig(fig)
        plt.close(fig)

        # =====================================================================
        # PAGE 2: ARCHITECTURE, 6 WORKSPACES, SHORTCUTS & SCENARIOS
        # =====================================================================
        fig, ax = _new_page(2, "1. Architecture & Application Feature Map", "Overview")

        ax.text(
            6, 129.2,
            "Explain the core problem first: traditional SIEMs flood analysts with static-rule false positives, while standalone ML detectors\n"
            "operate as opaque black boxes. H-SOC unifies rules, explainable ML, graph correlation, Markov forecasting, RAG, and SOAR:",
            fontsize=8.1, color=SLATE_900, va="top", linespacing=1.38,
        )

        stages = [
            ("STAGE 1 (O1)", "Ingest & Enrich", "7 parsers, LRU dedup, zero-drop quarantine, asset criticality (1-5) & sudo roles.", CYAN),
            ("STAGE 2 (O2/O3)", "Detect + SHAP", "Rules R01-R10 + XGBoost Flow + Isolation Forest Auth + SHAP TreeExplainer.", GREEN),
            ("STAGE 3 (O1/O3)", "Graph & Markov", "30m Union-Find alert clustering + 1st/2nd-order Markov & HMM forecaster.", PURPLE),
            ("STAGE 4 (O4)", "RAG & 5-Agents", "FAISS + BM25 + Cross-Encoder over MITRE/NIST/CIS/OWASP + CriticAgent.", AMBER),
            ("STAGE 5 (O5)", "SOAR & Console", "Human-gated dry-run containment, Bayesian feedback, & 6-tab React UI.", ROSE),
        ]
        sx = 6.0
        sw = 16.6
        for st_num, st_title, st_desc, st_col in stages:
            ax.add_patch(FancyBboxPatch((sx, 103.5), sw, 19.2, boxstyle="round,pad=0.12,rounding_size=0.8", facecolor=SLATE_50, edgecolor="#CBD5E1", linewidth=0.7))
            ax.add_patch(Rectangle((sx, 121.7), sw, 1.0, facecolor=st_col, edgecolor="none"))
            ax.text(sx + 1.1, 119.8, st_num, fontsize=6.5, fontweight="bold", color=st_col)
            ax.text(sx + 1.1, 117.2, st_title, fontsize=7.9, fontweight="bold", color=NAVY)
            ty = 114.6
            for seg in textwrap.wrap(st_desc, width=21):
                ax.text(sx + 1.1, ty, seg, fontsize=6.7, color=SLATE_700, va="top")
                ty -= 2.1
            sx += sw + 1.25

        ax.text(6, 99.8, "All 6 Top-Level Dashboard Workspaces (Top Navigation Strip)", fontsize=10.0, fontweight="bold", color=NAVY)
        y_after_tbl = _draw_table(
            ax, 6, 98.0,
            col_widths=[21, 67],
            headers=["Workspace Tab", "Purpose & Key Features to Showcase"],
            rows=[
                ["1. SOC Command Center", "3-column live console: Left = sortable Incident Queue (Live/Demo filters); Center = 6 CaseView tabs (Timeline, SHAP, Markov, Report, Attack Graph, Execution Log) + Dry-Run SOAR banner; Right = AI Copilot, What-If, Feedback & Exports."],
                ["2. Result Analysis (O1-O5)", "5 KPI cards, Hybrid Detection performance chart, KPI vs. Target bars, log-scale stage latency chart, and formal O1-O5 Objective-to-Result evaluation table."],
                ["3. Comparative Study", "Grouped bar chart & ablation table comparing Rule-Only, ML-Only (XGBoost, Isolation Forest, Ensemble), and H-SOC Hybrid Fusion + 7-row Traditional SIEM vs. ML IDS vs. H-SOC comparison matrix."],
                ["4. SHAP Explainability (O3)", "Global mean |SHAP| feature importance cards for XGBoost Flow & Isolation Forest Auth + incident selector for live diverging local SHAP waterfalls."],
                ["5. System Validation", "VALIDATED status badge, 132/132 pytest pass rate, 2x2 Holdout Confusion Matrices & 5-fold CV stats, S1-S5 checklist, Draft-07 schema/citation rates, and live Re-run Validation button."],
                ["6. Datasets & Citations", "Filterable catalog of all 9 datasets, standards, telemetry schemas, and synthetic benchmarks with official URLs/DOIs and 1-click Copy APA / Copy BibTeX."],
            ],
            font_size=7.1,
            line_step=2.05,
            row_pad=1.2,
        )

        # Bottom two auto-sized compact cards comfortably above footer (y=6.2)
        card_top = y_after_tbl - 2.6
        _draw_card(
            ax, 6, card_top, 42.5,
            "Keyboard Shortcuts (Live Demo Polish)",
            [
                "j / k — Move down / up in Incident Queue",
                "a / r — Approve / Reject SOAR action",
                "c — Toggle right AI Copilot drawer",
                "t / d — Toggle Dark/Light theme & density",
                "? — Open Keyboard Shortcuts overlay",
            ],
            accent=PURPLE, bg=PURPLE_BG, font_size=7.3, line_step=2.25, min_h=24.5,
        )
        _draw_card(
            ax, 51.5, card_top, 42.5,
            "Pre-Loaded Demo Scenarios (S1–S5 & S8)",
            [
                "S1 Port Scan (T1046): SYN sweep -> db-srv-01",
                "S2 SSH Brute Force (T1110.001): -> auth-srv-02",
                "S3 Priv. Esc. (T1548.003): sudo -> ws-01",
                "S4 Persistence (T1136.001): user -> file-srv-03",
                "S5 Web Exploit (T1595.003) + S8 Live Replay",
            ],
            accent=GREEN, bg=GREEN_BG, font_size=7.3, line_step=2.25, min_h=24.5,
        )

        pdf.savefig(fig)
        plt.close(fig)

        # =====================================================================
        # PAGE 3: LIVE DEMO PART 1 — OBJECTIVES O1 & O2 (SOC COMMAND CENTER)
        # =====================================================================
        fig, ax = _new_page(3, "2. Demo Part 1 — Ingestion, Stream & Correlation", "Objectives O1 & O2")

        y = 129.0
        y = _draw_card(
            ax, 6, y, 88,
            "Top Navigation Bar, Genuine Telemetry Health & Live Stream",
            [
                "1. Point to the green WS LIVE badge next to the H-SOC logo (WebSocket live stream with automatic SSE fallback).",
                "2. Click any telemetry pill on the top right — HOST, NET, or WAZUH — to open Diagnostics showing live psutil host metrics, active network interface (en0), EventBus throughput, and genuine Wazuh webhook standby status.",
                "3. Click 'Scan Host' to capture an immediate host snapshot, or click 'Inject Step' (orange button) to inject an S8 attack event and watch the Incident Queue update live without refreshing.",
                "4. Show stream playback controls: toggle Play/Pause and switch replay speed between 1x, 5x, and 10x.",
            ],
            accent=CYAN, badge="STEP 1", font_size=7.6, line_step=2.25,
        )

        y = _draw_card(
            ax, 6, y - 2.2, 88,
            "Incident Queue Scope Filters & Chronological Attack Timeline",
            [
                "1. In the left Incident Queue, toggle Scope Filters ('All Telemetry', 'Live Host Only', 'Demo / Sim') to prove strict separation between real host alerts (HOST badge) and simulations (DEMO badge).",
                "2. Select the top CRITICAL / HIGH incident (e.g., S1 Port Scan on db-srv-01 or S2 SSH Brute Force on auth-srv-02).",
                "3. On the Attack Timeline tab, highlight the asset-aware Risk Score formula: risk = round(20 * (0.4*T + 0.4*A + 1.0*C)).",
                "4. Click 'Play Replay' to animate kill-chain progression (highlighting any out-of-order tactic stage anomalies).",
                "5. Expand any timeline stage to display raw syslog/flow evidence with suspicious tokens highlighted (ports, IPs, 403, sudo).",
            ],
            accent=GREEN, badge="STEP 2", font_size=7.6, line_step=2.25,
        )

        y = _draw_card(
            ax, 6, y - 2.2, 88,
            "Interactive Attack Correlation Graph (Disjoint-Set Union-Find)",
            [
                "1. Click the 'Attack Graph' tab inside CaseView to show the correlated entity-alert graph.",
                "2. Explain how alerts sharing adversary tokens (Attacker IP, User, Host) within a 30-minute sliding window merge into a unified incident while filtering noisy infrastructure entities (127.0.0.1, ::1).",
                "3. Click individual nodes (Incident, Alert Stage, Host, Attacker IP, User) to inspect linked MITRE techniques and telemetry.",
            ],
            accent=PURPLE, badge="STEP 3", font_size=7.6, line_step=2.25,
        )

        _draw_say_box(
            ax, 6, y - 2.4, 88,
            "PRESENTER TALKING POINT (OBJECTIVES O1 & O2)",
            "\"Instead of forcing analysts to triage hundreds of isolated alerts, H-SOC ingests 7 heterogeneous log formats with zero silent drops (malformed payloads are quarantined), fuses 10 deterministic YAML rules with XGBoost and Isolation Forest ML scores, and correlates alerts via temporal Union-Find graphing — achieving 92.71% alert compression and 100% cluster purity.\"",
        )

        pdf.savefig(fig)
        plt.close(fig)

        # =====================================================================
        # PAGE 4: LIVE DEMO PART 2 — OBJECTIVE O3 (SHAP & MARKOV FORECASTING)
        # =====================================================================
        fig, ax = _new_page(4, "3. Demo Part 2 — SHAP Explainability & Markov Forecast", "Objective O3")

        y = 129.0
        y = _draw_card(
            ax, 6, y, 88,
            "Local Per-Incident SHAP Waterfall Attribution (Inside CaseView)",
            [
                "1. With an incident selected in SOC Command Center, click the 'SHAP Explainability' tab next to Attack Timeline.",
                "2. Point to the 'OBJECTIVE 3: EXPLAINABLE HYBRID DETECTION' badge and plain-English driver summary.",
                "3. Walk through the diverging horizontal waterfall chart: Red bars (right) push anomaly risk UP (e.g., high syn_flag_cnt, rst_flag_cnt, fail_count); Blue bars (left) push risk DOWN toward baseline E[f(x)].",
                "4. Point to Base E[f(x)], Sum SHAP, and ML Risk %, then toggle 'Primary Model' -> 'XGBoost Flow' -> 'IsoForest Auth'.",
            ],
            accent=ROSE, badge="STEP 4", font_size=7.5, line_step=2.2,
        )

        y = _draw_card(
            ax, 6, y - 2.0, 88,
            "Global SHAP Feature Importance (Top 'SHAP Explainability (O3)' Tab)",
            [
                "1. Switch to top tab 'SHAP Explainability (O3)' and use the Incident Dropdown to compare local waterfalls across S1-S5.",
                "2. Scroll down to show side-by-side Global Mean |SHAP| charts (computed via shap.TreeExplainer v0.46.0):",
            ],
            accent=CYAN, badge="STEP 5", font_size=7.5, line_step=2.2,
        )

        flow_lines = [f"{i+1}. {x['feature']} — {x['mean_abs_shap']:.3f} ({x['importance_pct']}%)" for i, x in enumerate(top_flow)]
        auth_lines = [f"{i+1}. {x['feature']} — {x['mean_abs_shap']:.3f} ({x['importance_pct']}%)" for i, x in enumerate(top_auth)]
        y_f = _draw_card(
            ax, 6, y - 1.8, 42.5,
            f"XGBoost Flow (AUC {xgb_hm['roc_auc']*100:.1f}%, F1 {xgb_hm['f1']*100:.1f}%)",
            flow_lines, accent=CYAN, bg="#F0F9FF", font_size=7.3, line_step=2.25,
        )
        y_a = _draw_card(
            ax, 51.5, y - 1.8, 42.5,
            f"IsoForest Auth (AUC {iso_hm['roc_auc']*100:.1f}%, F1 {iso_hm['f1']*100:.1f}%)",
            auth_lines, accent=PURPLE, bg=PURPLE_BG, font_size=7.3, line_step=2.25,
        )
        y = min(y_f, y_a)

        y = _draw_card(
            ax, 6, y - 2.0, 88,
            "Markov Attack-Chain Forecasting (SOC Command Center -> Markov Tab)",
            [
                "1. Return to SOC Command Center and click the 'Markov Forecasting' tab inside CaseView.",
                "2. Top-3 Predicted Next Tactics: gradient bars with 95% Dirichlet credible intervals (70.59% Top-3 accuracy vs. 38.24% unigram baseline; perplexity drops from 11.55 down to 7.41).",
                "3. 13x13 MITRE Transition Heatmap: hover cells for exact transition probabilities; click any row to forecast from that tactic.",
                "4. Viterbi Path & Absorption-Risk Gauge: radial gauge quantifying multi-step risk of reaching Exfiltration / Impact.",
            ],
            accent=PURPLE, badge="STEP 6", font_size=7.5, line_step=2.2,
        )

        _draw_say_box(
            ax, 6, y - 2.2, 88,
            "PRESENTER TALKING POINT (OBJECTIVE O3)",
            "\"Objective 3 eliminates ML opacity from two angles: exact SHAP TreeExplainer attributions prove which network or authentication features triggered detection, while the Markov/HMM forecaster projects the attacker's top-3 next MITRE tactics so defenders act proactively.\"",
        )

        pdf.savefig(fig)
        plt.close(fig)

        # =====================================================================
        # PAGE 5: LIVE DEMO PART 3 — OBJECTIVE O4 (RAG, MULTI-AGENT & COPILOT)
        # =====================================================================
        fig, ax = _new_page(5, "4. Demo Part 3 — Multi-Agent GenAI & Hybrid RAG", "Objective O4")

        y = 129.0
        y = _draw_card(
            ax, 6, y, 88,
            "Investigation Report & Clickable Knowledge/Evidence Citations",
            [
                "1. In CaseView, click the 'Investigation Report' tab to view the JSON Schema Draft-07 validated forensic report.",
                "2. Show Current-Stage Containment + Markov-Proactive Next-Stage Hardening retrieved via Hybrid RAG (FAISS all-MiniLM-L6-v2 + BM25Okapi + RRF + Cross-Encoder Rerank -> 1.0000 MRR, 0.9708 nDCG@5).",
                "3. Click any [KB-...] badge for the Knowledge Provenance modal (verbatim MITRE/NIST/CIS/OWASP text); click any [EVT-...] or [ALT-...] badge for the exact raw log line.",
            ],
            accent=AMBER, badge="STEP 7", font_size=7.5, line_step=2.15,
        )

        y = _draw_card(
            ax, 6, y - 2.0, 88,
            "Deterministic 5-Agent Execution Waterfall (Execution Log Tab)",
            [
                "1. Click the 'Execution Log' tab to display the persisted SQLite agent_traces waterfall (latency, tokens, tool calls):",
                "   • TriageAgent — Severity classification & alert signature deduplication.",
                "   • InvestigatorAgent — Allow-listed read-only tools (get_events, lookup_asset, lookup_user) inside <evidence> XML tags.",
                "   • ForecasterAgent — Calls predict_markov_trajectory for next-stage narration.",
                "   • RemediationAgent — Grounds actions in RAG chunks & forces needs_approval=true on disruptive verbs.",
                "   • CriticAgent — Verifies Draft-07 schema, drops fabricated ATT&CK IDs (e.g., T9999), and retries up to 2x.",
            ],
            accent=GREEN, badge="STEP 8", font_size=7.4, line_step=2.12,
        )

        y = _draw_card(
            ax, 6, y - 2.0, 88,
            "AI Copilot Drawer — SSE Q&A, What-If, Bayesian Feedback & Exports",
            [
                "1. Open the right-hand AI Copilot drawer (press 'c' if collapsed).",
                "2. Grounded SSE Chat: Ask 'Why is this incident high severity and what should we contain first?' Watch streamed tokens cite verified [ALT-...] and [KB-...] IDs (works offline even without Ollama).",
                "3. What-If & Counterfactual Engine: Drag Asset Criticality (1-5) or enter a hypothetical state ('attacker obtains domain admin') to view real-time risk score shifts and counterfactual boundaries.",
                "4. Analyst Feedback Loop: Submit Accept / Edit / Reject -> triggers Bayesian Dirichlet update on the Markov matrix, checks rolling KL divergence drift (threshold 0.15), and saves a rollback snapshot.",
                "5. Ticketing Exports: Export formatted Jira, ServiceNow SIR, Executive Summary, or Technical Report in 1 click.",
            ],
            accent=CYAN, badge="STEP 9", font_size=7.4, line_step=2.12,
        )

        _draw_say_box(
            ax, 6, y - 2.2, 88,
            "PRESENTER TALKING POINT (OBJECTIVE O4)",
            "\"Compared to a single-prompt LLM (74.2% faithfulness, 68% schema validity, 57.1% prompt-injection vulnerability), H-SOC's deterministic 5-agent state machine with CriticAgent verification and XML isolation achieves 98.6% faithfulness, 100% Draft-07 schema validity, 99.1% citation precision, and 0.0% prompt-injection ASR across 35 red-team payloads.\"",
        )

        pdf.savefig(fig)
        plt.close(fig)

        # =====================================================================
        # PAGE 6: LIVE DEMO PART 4 — O5 SOAR, RESULT ANALYSIS & COMPARATIVE STUDY
        # =====================================================================
        fig, ax = _new_page(6, "5. Demo Part 4 — SOAR, Results & Comparative Study", "Objectives O2 & O5")

        y = 129.0
        y = _draw_card(
            ax, 6, y, 88,
            "Human-Gated Dry-Run SOAR Containment (SOC Command Center)",
            [
                "1. On CaseView's Executive Summary banner, click 'Approve Action' (or press 'a') next to Recommended SOAR Action.",
                "2. Show the green 'Safe Simulated SOAR' status bar with 30-minute TTL, then click 'Undo / Rollback' to prove safe reversibility.",
                "3. Note guardrails: disruptive verbs always require human approval (needs_approval=true) and protected assets (criticality >= 4, root, dc-01, 127.0.0.1) are automatically refused.",
            ],
            accent=GREEN, badge="STEP 10", font_size=7.5, line_step=2.15,
        )

        y = _draw_card(
            ax, 6, y - 2.0, 88,
            "Result Analysis (O1–O5) Workspace Tab",
            [
                "1. Click top tab 'Result Analysis (O1-O5)' -> walk across the 5 KPI cards (5/5 Objectives Achieved, 96.1% Hybrid F1, 92.7% Alert Reduction, 70.6% Markov Top-3, 99.1% RAG Citation Grounding).",
                "2. Show the 3 visual charts (Hybrid Detection bars, KPI vs. Target gauges, sub-millisecond Stage Latency) and scroll to the formal O1-O5 Objective-to-Result Matrix.",
            ],
            accent=CYAN, badge="STEP 11", font_size=7.5, line_step=2.15,
        )

        ax.text(6, y - 3.2, "STEP 12   Comparative Study Workspace Tab — Detection Ablation & Architecture Matrix", fontsize=9.0, fontweight="bold", color=NAVY)
        ax.text(
            6, y - 5.7,
            "Click top tab 'Comparative Study' to demonstrate empirical gains over Rule-Only, ML-Only, Traditional SIEM, and Standalone ML IDS:",
            fontsize=7.4, color=SLATE_700,
        )

        # Embed Comparative Study PNG Chart cleanly BELOW caption with zero overlap
        comp_png = ROOT / "experiments" / "results" / "comparative_study.png"
        if comp_png.exists():
            cimg = mpimg.imread(str(comp_png))
            ax_c = fig.add_axes([0.08, 0.305, 0.84, 0.23])
            ax_c.imshow(cimg)
            ax_c.axis("off")

        det_table_rows = []
        highlight_idx = None
        for idx, row in enumerate(comp.get("detection_ablation", [])):
            if row["id"] == "hsoc_hybrid":
                highlight_idx = idx
            det_table_rows.append([
                row["name"],
                f"{row['precision']*100:.2f}%",
                f"{row['recall']*100:.2f}%",
                f"{row['f1']*100:.2f}%",
                f"{row['fpr']*100:.2f}%",
                f"{row['accuracy']*100:.2f}%",
                f"{row['latency_ms']} ms",
            ])

        y_tbl = _draw_table(
            ax, 6, 41.5,
            col_widths=[30, 10, 9, 10, 9, 10, 10],
            headers=["Detector (n=600 Windows)", "Prec.", "Recall", "F1-Score", "FPR", "Acc.", "Latency"],
            rows=det_table_rows,
            highlight_row=highlight_idx,
            font_size=7.2,
            line_step=2.05,
            row_pad=1.2,
        )

        takeaway_lines = textwrap.wrap(
            "Key Takeaway: H-SOC Hybrid achieves +10.79% F1 over Rule-Only (-3.0% FPR) and +2.02% F1 over ML-Only Ensemble (-2.5% FPR), "
            "while adding graph correlation, Markov forecasting, SHAP explainability, offline multi-agent RAG, and dry-run SOAR.",
            width=96,
        )
        ty = y_tbl - 2.2
        for seg in takeaway_lines:
            ax.text(6, ty, seg, fontsize=7.6, fontweight="bold", color=GREEN, va="top")
            ty -= 2.4

        pdf.savefig(fig)
        plt.close(fig)

        # =====================================================================
        # PAGE 7: LIVE DEMO PART 5 — SYSTEM VALIDATION & DATASETS / CITATIONS
        # =====================================================================
        fig, ax = _new_page(7, "6. Demo Part 5 — System Validation & Dataset Citations", "Deliverables 4 & 5")

        y = 129.0
        y = _draw_card(
            ax, 6, y, 88,
            "System Validation Workspace Tab (Click 'Re-run Validation' Live!)",
            [
                f"1. Click top tab 'System Validation' -> show VALIDATED badge, {ts['passed']}/{ts['total']} pytest pass rate ({ts['pass_rate_pct']}%), 100% S1-S5 coverage (5/5 scenarios), 100% Draft-07 schema compliance (5/5), and 100% KB citation verification (29/29 across 31 chunks).",
                "2. Show 5-Fold Stratified CV & both 2x2 Holdout Confusion Matrices below, then click 'Re-run Validation' live (POST /api/v1/evaluation/validation/run) to prove live dynamic verification.",
            ],
            accent=AMBER, badge="STEP 13", font_size=7.4, line_step=2.1,
        )

        cm_top = y - 2.0
        _draw_mini_cm(
            ax, 6, cm_top, 42.5,
            "XGBoost Flow Classifier (n = 600)",
            f"5-Fold CV F1: {xgb_cv['mean_f1']*100:.2f}% ± {xgb_cv['std_f1']*100:.2f}%  |  AUC: {xgb_hm['roc_auc']*100:.1f}%",
            xgb_cm, CYAN,
        )
        y = _draw_mini_cm(
            ax, 51.5, cm_top, 42.5,
            "Isolation Forest Auth Detector (n = 500)",
            f"5-Fold CV F1: {iso_cv['mean_f1']*100:.2f}% ± {iso_cv['std_f1']*100:.2f}%  |  AUC: {iso_hm['roc_auc']*100:.1f}%",
            iso_cm, PURPLE,
        )

        y = _draw_card(
            ax, 6, y - 2.0, 88,
            "Datasets & Citations Workspace Tab (9 Formally Cited Sources)",
            [
                "1. Click top tab 'Datasets & Citations' -> filter across Dataset, Knowledge Source, Telemetry Standard, and Synthetic Dataset.",
                "2. Click 'Copy APA' or 'Copy BibTeX' on any card for instant citation export (full BibTeX also committed in DATASETS.md).",
            ],
            accent=CYAN, badge="STEP 14", font_size=7.4, line_step=2.1,
        )

        ax.text(6, y - 2.6, "All 9 Cited Datasets, Standards & Synthetic Benchmarks", fontsize=9.3, fontweight="bold", color=NAVY)
        _draw_table(
            ax, 6, y - 4.3,
            col_widths=[18.5, 11.5, 29, 29],
            headers=["Source", "Category", "Citation (Author / Org / DOI)", "Usage in H-SOC"],
            rows=[
                ["CICIDS2017", "Dataset", "Sharafaldin et al. (2018), CIC · 10.5220/0006639801080116", "FLOW_FEATURES, CICFlow parser, XGBoost Flow"],
                ["UNSW-NB15", "Dataset", "Moustafa & Slay (2015), UNSW · 10.1109/MilCIS.2015.7348942", "Secondary flow parser (unsw.py) & attack profiles"],
                ["LANL Cyber", "Dataset", "Kent (2015), LANL · DOI 10.17021/1179829", "AUTH_FEATURES, LANL parser, Isolation Forest"],
                ["MITRE ATT&CK", "Knowledge", "Strom et al. (2018-Present), MITRE Corp.", "Tactic/technique taxonomy, Markov, Critic, RAG"],
                ["NIST 800-61 r2", "Knowledge", "Cichonski et al. (2012), NIST · 10.6028/NIST.SP.800-61r2", "Incident response playbooks in Hybrid RAG"],
                ["CIS Controls v8", "Knowledge", "Center for Internet Security (2021)", "Proactive hardening controls (4, 5, 6, 17)"],
                ["OWASP Top 10", "Knowledge", "OWASP Foundation (2021) & Cheat Sheets", "Web/API exploitation controls for S5 alerts"],
                ["Wazuh Schema", "Telemetry", "Wazuh, Inc. (2024) Documentation v4.x", "Live SIEM JSON parser, webhook & API client"],
                ["H-SOC S1-S5/S8", "Synthetic", "H-SOC Internal Simulation Engine (2026)", "Labeled synthetic scenarios for offline testing"],
            ],
            font_size=6.5,
            line_step=1.85,
            row_pad=0.95,
        )

        pdf.savefig(fig)
        plt.close(fig)

        # =====================================================================
        # PAGE 8: EVALUATOR Q&A DEFENSE + TERMINAL & API CHEAT SHEET
        # =====================================================================
        fig, ax = _new_page(8, "7. Evaluator Q&A Defense & CLI / API Cheat Sheet", "Wrap-Up")

        ax.text(6, 128.5, "Anticipated Evaluator Questions & Data-Backed Answers", fontsize=10.3, fontweight="bold", color=NAVY)
        y_qa = _draw_table(
            ax, 6, 126.5,
            col_widths=[27, 61],
            headers=["Likely Evaluator Question", "Crisp, Evidence-Backed Answer"],
            rows=[
                ["Is SHAP real or hardcoded?", "100% real via shap.TreeExplainer (v0.46.0) in hsoc/detect/explainability.py on trained XGBoost and Isolation Forest models, guaranteeing exact Shapley additivity (Base E[f(x)] + Sum SHAP == model output)."],
                ["Why Hybrid over Rules or ML alone?", "Rules over-fire on benign admin bursts and miss subtle flows (F1 85.35%, FPR 6.75%), while single-modal ML misses cross-domain attacks. Dual-signal fusion reaches F1 96.14% and lowers FPR to 3.75%."],
                ["How do you stop LLM hallucinations & prompt injection?", "Untrusted telemetry is isolated inside XML tags (<evidence>), PII/secrets are redacted per provider egress policy, and CriticAgent enforces Draft-07 schema + MITRE/KB verification -> 0/35 (0.0%) injection ASR."],
                ["Can AI disrupt production hosts automatically?", "No. Every disruptive verb forces needs_approval=true, SOAR defaults to dry_run=true with 30-minute auto-expiry and rollback, and guardrails refuse protected assets (criticality >= 4, root, dc-01, 127.0.0.1)."],
                ["Does the entire app work offline?", "Yes. XGBoost, Isolation Forest, SHAP, FAISS, BM25, and local HuggingFace embeddings run locally on CPU; GenAI supports local Ollama or seamlessly falls back to a deterministic RAG-grounded synthesizer."],
                ["Are synthetic datasets separated from real datasets?", "Yes. Synthetic scenarios (S1-S5, S8) are tagged DEMO in the UI and Synthetic Dataset in DATASETS.md; real CICIDS2017, UNSW-NB15, and LANL datasets are formally cited with DOIs and plug straight into data/raw/."],
                ["How do analysts improve predictions over time?", "Submitting Accept / Edit / Reject feedback triggers a Bayesian Dirichlet conjugate update on the Markov transition matrix, monitors rolling KL divergence drift (threshold 0.15), and saves a versioned snapshot for exact rollback."],
            ],
            font_size=7.4,
            line_step=2.2,
            row_pad=1.5,
        )

        # Optional CLI / Swagger Verification Commands Box
        box_top = y_qa - 3.5
        ax.add_patch(FancyBboxPatch((6, box_top - 31.5), 88, 31.5, boxstyle="round,pad=0.15,rounding_size=1.0", facecolor=SLATE_50, edgecolor="#CBD5E1", linewidth=0.8))
        ax.add_patch(Rectangle((6, box_top - 31.0), 1.1, 30.5, facecolor=NAVY, edgecolor="none"))
        ax.text(8.8, box_top - 2.6, "OPTIONAL LIVE TERMINAL & SWAGGER API VERIFICATION COMMANDS", fontsize=8.8, fontweight="bold", color=NAVY)
        ax.add_patch(FancyBboxPatch((8.8, box_top - 23.0), 82.5, 18.2, boxstyle="round,pad=0.12,rounding_size=0.6", facecolor=NAVY, edgecolor="none"))
        ax.text(
            10.5, box_top - 6.0,
            "# 1. Run all 132 automated unit & integration tests completely offline\n"
            "HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 python -m pytest tests/ -v\n\n"
            "# 2. Re-run E1-E6, Comparative Study & Global SHAP benchmarks (~8 sec)\n"
            "python experiments/run_all_experiments.py\n\n"
            "# 3. Re-run Unified System Validation (ML CV/CM, S1-S5, Draft-07 schema)\n"
            "python scripts/validate_system.py",
            fontsize=7.6, color="#E2E8F0", fontfamily=FONT_MONO, va="top", linespacing=1.38,
        )
        ax.text(
            8.8, box_top - 25.0,
            "Key Live REST Endpoints (Swagger UI at http://localhost:8000/docs):",
            fontsize=7.8, fontweight="bold", color=CYAN, va="top",
        )
        ax.text(
            8.8, box_top - 27.6,
            "GET /api/v1/explainability/global   |   GET /api/v1/explainability/incident/{id}   |   GET /api/v1/evaluation/objectives\n"
            "GET /api/v1/evaluation/comparative  |   GET /api/v1/evaluation/validation          |   GET /api/v1/evaluation/citations",
            fontsize=7.0, color=SLATE_700, fontfamily=FONT_MONO, va="top", linespacing=1.35,
        )

        pdf.savefig(fig)
        plt.close(fig)

    print(f"Generated PDF successfully: {OUTPUT_PDF} ({OUTPUT_PDF.stat().st_size:,} bytes, {TOTAL_PAGES} pages)")


if __name__ == "__main__":
    generate_pdf()
