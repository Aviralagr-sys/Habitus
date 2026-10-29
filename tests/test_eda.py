import nbformat
import numpy as np
import pandas as pd
import pytest
from pathlib import Path

from statsmodels.tsa.stattools import adfuller


def test_eda_notebook_structure():
    nb_path = Path("analysis/eda.ipynb")
    assert nb_path.exists(), "analysis/eda.ipynb must exist"
    
    with open(nb_path, "r", encoding="utf-8") as f:
        nb = nbformat.read(f, as_version=4)
        
    assert len(nb.cells) >= 10, "Notebook must contain all required EDA cells"
    
    # Check that key sections are present
    source_text = "\n".join(c.source for c in nb.cells)
    assert "Section A: Configuration and Data Loading" in source_text
    assert "Section B: Data Quality and Coverage" in source_text
    assert "Section C: Exploratory Visualisations" in source_text
    assert "Section D: Stationarity and Augmented Dickey-Fuller" in source_text
    assert "Section E: Autocorrelation (ACF) and Partial Autocorrelation" in source_text
    assert "Section F: Findings, Limitations, and Recommendations" in source_text


def test_adf_test_logic_on_known_series():
    # 1. Stationary series (AR(1) with phi=0.3)
    np.random.seed(42)
    n = 200
    e = np.random.normal(0, 1, n)
    y_stationary = np.zeros(n)
    for t in range(1, n):
        y_stationary[t] = 0.3 * y_stationary[t-1] + e[t]
        
    res_stat = adfuller(y_stationary, autolag="AIC")
    assert res_stat[1] < 0.05, "Stationary AR(1) should reject H0"

    # 2. Non-stationary random walk
    y_rw = np.cumsum(e)
    res_rw = adfuller(y_rw, autolag="AIC")
    # p-value of pure random walk is typically > 0.05
    assert res_rw[1] > 0.05, "Random walk should fail to reject H0"
