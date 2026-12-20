"""Các đại lượng thống kê. Không loại bỏ outlier: mọi mẫu đo được đều nằm trong bảng.

P95/P99 là thống kê thứ tự kiểu nearest-rank, nên mỗi giá trị báo cáo là một độ trễ đã thực sự xảy ra.
"""
import numpy as np
import pandas as pd
from scipy import stats


def describe(ns):
    """Tóm tắt một dãy thời gian (ns) sang micro giây."""
    x = np.asarray(ns, dtype=float) / 1000
    mean, std = x.mean(), x.std(ddof=1) if len(x) > 1 else np.nan
    return pd.Series({
        "n": len(x), "mean_us": mean, "median_us": np.median(x), "std_us": std, "min_us": x.min(), "max_us": x.max(),
        "p95_us": np.percentile(x, 95, method="inverted_cdf"), "p99_us": np.percentile(x, 99, method="inverted_cdf"),
        "cv_pct": 100 * std / mean, "ops_per_s": 1e6 / mean,
    })


def summarize(df, keys, value="ns"):
    """Gộp mọi batch, kèm khoảng trung vị giữa các batch để thấy độ lặp lại."""
    out = df.groupby(keys, sort=False)[value].apply(describe).unstack()
    per_batch = df.groupby([*keys, "batch"], sort=False)[value].median().groupby(keys, sort=False)
    out["batch_median_min_us"], out["batch_median_max_us"] = per_batch.min() / 1000, per_batch.max() / 1000
    out["n"] = out["n"].astype(int)
    return out.reset_index()


def paired_batch_difference(df, key, a, b, value):
    """Chênh lệch trung vị b - a, ghép cặp theo batch; khoảng tin cậy 95% theo phân phối t.

    Đơn vị độc lập là batch chứ không phải từng mẫu: các mẫu trong cùng tiến trình tương quan với nhau,
    coi chúng là độc lập sẽ cho khoảng tin cậy hẹp giả tạo.
    """
    sel = df[df[key].isin([a, b])]
    m = sel.groupby([key, "batch"])[value].median().unstack(0) / 1000
    pooled = sel.groupby(key)[value].median()
    d = (m[b] - m[a]).to_numpy()
    half = stats.t.ppf(0.975, len(d) - 1) * d.std(ddof=1) / np.sqrt(len(d)) if len(d) > 1 else np.nan
    return {"diff_us": d.mean(), "ci95_low_us": d.mean() - half, "ci95_high_us": d.mean() + half,
            "ratio": pooled[b] / pooled[a], "batches": len(d)}
