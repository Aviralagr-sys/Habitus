"""GPU readings from nvidia-smi: the only thermal sensor Windows exposes without admin rights."""
from types import SimpleNamespace

from telemetry import advisor, collect


def _run(stdout):
    return lambda *a, **k: SimpleNamespace(stdout=stdout)


def test_parses_a_laptop_gpu(monkeypatch):
    monkeypatch.setattr(collect, "_SMI", "nvidia-smi")
    got = collect.gpu_readings(run=_run("43, 0, 16.99, 512, 6144\n"))
    assert got == {"gpu.temp_c": 43.0, "gpu.util_pct": 0.0, "gpu.power_w": 16.99, "gpu.mem_used_pct": 8.3}


def test_no_nvidia_gpu_or_a_broken_driver_reports_nothing(monkeypatch):
    monkeypatch.setattr(collect, "_SMI", "")
    assert collect.gpu_readings() == {}
    monkeypatch.setattr(collect, "_SMI", "nvidia-smi")
    assert collect.gpu_readings(run=_run("")) == {}
    def boom(*a, **k): raise OSError("driver gone")
    assert collect.gpu_readings(run=boom) == {}


def test_a_hot_gpu_raises_an_alert_with_steps():
    rule = next(r for r in advisor.RULES if r.key == "gpu.temp_c")
    assert (rule.warn, rule.crit, rule.unit) == (87, 93, "°C")
    assert len(advisor.TIPS["gpu.temp_c"]) == 3


# --------------------------------------------------------------- CPU temperature from the admin helper

def _write(tmp_path, body):
    p = tmp_path / "sensors.json"
    p.write_text(body, encoding="utf-8")
    return str(p)


def test_helper_reading_fills_cpu_temperature(tmp_path):
    p = _write(tmp_path, '{"cpu_temp_c": 71, "fan_rpm": [3200, 3400], "source": "hp_bios", "t": 1000}')
    assert collect.helper_readings(p, now=1010) == {"sys.temp_max_c": 71.0}   # old files may still carry fan_rpm: ignored


def test_a_stopped_helper_or_a_bad_file_is_ignored(tmp_path):
    p = _write(tmp_path, '{"cpu_temp_c": 71, "fan_rpm": [3200], "t": 1000}')
    assert collect.helper_readings(p, now=1000 + 61) == {}                       # stale: helper stopped
    assert collect.helper_readings(str(tmp_path / "missing.json"), now=1000) == {}
    assert collect.helper_readings(_write(tmp_path, "{half a fi"), now=1000) == {}
    assert collect.helper_readings(_write(tmp_path, '{"cpu_temp_c": 900, "fan_rpm": ["x", -5], "t": 1000}'), now=1000) == {}
