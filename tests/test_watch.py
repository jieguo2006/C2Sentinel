from c2sentinel.watch import FlowTracker


def test_syn_bounded_samples_and_dedup():
    t = FlowTracker()
    k = ("a", "b", 8443, "tcp")

    # connection 1: SYN (+100), data (+500), FIN
    t.on_tcp(1.00, k, 100, True, False, False, False)
    t.on_tcp(1.02, k, 100, True, False, False, False)   # duplicate SYN
    t.on_tcp(1.10, k, 500, False, True, False, False)
    t.on_tcp(1.20, k, 0, False, False, True, False)     # FIN closes
    t.on_tcp(1.30, k, 44, False, True, False, False)    # stray, no SYN -> ignored

    assert len(t.samples[k]) == 1
    # (start, bytes_out, bytes_in, duration)
    assert t.samples[k][0][1] == 600

    # connection 2, more than syn_dedup later
    t.on_tcp(3.00, k, 0, True, False, False, False)
    t.on_tcp(3.10, k, 700, False, True, False, False)
    t.on_tcp(3.20, k, 0, False, False, True, False)

    assert len(t.samples[k]) == 2
    assert [out for _, out, _, _ in t.samples[k]] == [600, 700]


def test_udp_each_datagram_is_a_sample():
    t = FlowTracker()
    k = ("a", "b", 53, "udp")
    for i in range(3):
        t.on_udp(10.0 + i, k, 80)
    assert len(t.samples[k]) == 3


def test_records_shape():
    t = FlowTracker()
    k = ("10.0.0.1", "10.0.0.2", 8443, "tcp")
    t.on_tcp(1.0, k, 10, True, False, False, False)
    t.on_tcp(1.1, k, 90, False, True, False, False)
    t.on_tcp(1.2, k, 0, False, False, True, False)
    r = t.records()[0]
    assert r["src"] == "10.0.0.1" and r["dport"] == 8443
    assert r["bytes_out"] == 100 and r["proto"] == "tcp"


def test_udp_samples_are_records():
    t = FlowTracker()
    t.on_udp(1.0, ("10.0.0.1", "8.8.8.8", 53, "udp"), 120)
    r = t.records()[0]
    assert r["bytes_out"] == 120 and r["proto"] == "udp"


def test_reverse_bytes_and_duration():
    t = FlowTracker()
    k = ("10.0.0.1", "10.0.0.2", 4444, "tcp")
    t.on_tcp(1.0, k, 100, True, False, False, False)
    t.on_tcp_rev(5.0, k, 900)
    t.on_tcp(6.0, k, 40, False, True, False, False)
    t.on_tcp(6.1, k, 0, False, False, True, False)
    r = t.records()[0]
    assert r["bytes_in"] == 900
    assert abs(r["duration"] - 5.0) < 0.2


def test_open_connection_is_visible():
    t = FlowTracker()
    k = ("10.0.0.1", "10.0.0.2", 4444, "tcp")
    t.on_tcp(1.0, k, 100, True, False, False, False)
    # no FIN yet: records() must still expose the in-progress session
    r = t.records()[0]
    assert r["bytes_out"] == 100 and r["duration"] > 0
