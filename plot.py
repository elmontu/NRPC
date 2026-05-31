"""Generate the paper's figures from the CSVs written by full_suite.

Run after `./full_suite` has produced results_*.csv in the current
directory.  Missing CSVs are skipped with a notice; other errors propagate
so they aren't silently lost.
"""

import os
import sys

import pandas as pd
import matplotlib.pyplot as plt

# Academic styling.
plt.style.use("seaborn-v0_8-whitegrid")
plt.rcParams.update({
    "font.size": 12,
    "axes.titlesize": 14,
    "axes.labelsize": 12,
    "lines.linewidth": 2.5,
    "legend.fontsize": 11,
})


def save_fig(name: str) -> None:
    plt.tight_layout()
    plt.savefig(name)
    print(f"Generated {name}")
    plt.close()


def _read_csv_or_skip(path: str):
    """Return a DataFrame or None if the CSV is missing."""
    if not os.path.isfile(path):
        print(f"skip: {path} not found (run ./full_suite first)",
              file=sys.stderr)
        return None
    return pd.read_csv(path)


def plot_robustness() -> None:
    df = _read_csv_or_skip("results_random.csv")
    if df is None:
        return
    plt.figure(figsize=(6, 4))
    plt.plot(df["BER"] * 100, df["SuccessRate"] * 100, "b-",
             label="RobustNRPC")
    plt.scatter(df["BER"] * 100, df["SuccessRate"] * 100,
                color="blue", s=20)
    plt.axvline(x=0.01, color="red", linestyle="--", label="RS limit")
    plt.xlabel("Bit Error Rate (%)")
    plt.ylabel("Success Rate (%)")
    plt.legend()
    save_fig("fig_1_robustness.pdf")


def plot_burst() -> None:
    df = _read_csv_or_skip("results_burst.csv")
    if df is None:
        return
    plt.figure(figsize=(6, 4))
    plt.plot(df["BurstBytes"], df["SuccessRate"] * 100, "g-",
             label="RobustNRPC")
    plt.scatter(df["BurstBytes"], df["SuccessRate"] * 100,
                color="green", s=20)
    plt.xlabel("Burst Length (Bytes)")
    plt.ylabel("Success Rate (%)")
    plt.legend()
    save_fig("fig_2_burst.pdf")


def plot_throughput_listsize() -> None:
    df = _read_csv_or_skip("results_throughput.csv")
    if df is None:
        return
    plt.figure(figsize=(6, 4))
    plt.plot(df["ListSize"], df["EncodeMBs"], "c--", label="Encode")
    plt.plot(df["ListSize"], df["DecodeMBs"], "b-o", label="Decode")
    plt.xscale("log", base=2)
    plt.xticks(df["ListSize"], df["ListSize"])
    plt.xlabel("SCL List Size (L)")
    plt.ylabel("Throughput (MB/s)")
    plt.legend()
    save_fig("fig_3_throughput.pdf")


def plot_size_scalability() -> None:
    df = _read_csv_or_skip("results_size.csv")
    if df is None:
        return
    plt.figure(figsize=(6, 4))
    plt.plot(df["SizeBytes"] / 1e6, df["EncodeMBs"], "c--", label="Encode")
    plt.plot(df["SizeBytes"] / 1e6, df["DecodeMBs"], "b-o", label="Decode")
    plt.xscale("log")
    plt.xlabel("File Size (MB)")
    plt.ylabel("Throughput (MB/s)")
    plt.legend()
    save_fig("fig_4_scalability.pdf")


def plot_ramp() -> None:
    # Columns match full_suite.cpp: k,t1,Overhead,EncodeMBs
    df = _read_csv_or_skip("results_ramp.csv")
    if df is None:
        return
    fig, ax1 = plt.subplots(figsize=(6, 4))
    ax1.set_xlabel("Reconstruction Threshold (k)")
    ax1.set_ylabel("Overhead (x)", color="tab:red")
    ax1.plot(df["k"], df["Overhead"], "r-s")
    ax1.tick_params(axis="y", labelcolor="tab:red")

    ax2 = ax1.twinx()
    ax2.set_ylabel("Throughput (MB/s)", color="tab:blue")
    ax2.plot(df["k"], df["EncodeMBs"], "b-o")
    ax2.tick_params(axis="y", labelcolor="tab:blue")

    plt.title("Ramp Tuning (n=20)")
    save_fig("fig_5_ramp.pdf")


def main() -> None:
    plot_robustness()
    plot_burst()
    plot_throughput_listsize()
    plot_size_scalability()
    plot_ramp()


if __name__ == "__main__":
    main()
