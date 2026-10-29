from telemetry.collect import Sampler
import time

def test_sampler_emits_deltas_and_no_identifiers():
    s = Sampler(); s.sample(); time.sleep(0.5); m = s.sample()
    assert m["interval_s"] and m["cpu.percent_total"] is not None
    assert "net.bytes_sent_delta" in m
    assert not any("name" in k or "cmd" in k or "addr" in k for k in m)
