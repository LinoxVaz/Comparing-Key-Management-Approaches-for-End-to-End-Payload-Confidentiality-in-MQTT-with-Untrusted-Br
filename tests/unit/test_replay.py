from common.replay import ReplayGuard, ReplayWindow


def test_in_order_accepted():
    w = ReplayWindow(1024)
    assert all(w.check_and_mark(s) for s in range(100))


def test_duplicate_rejected():
    w = ReplayWindow(1024)
    assert [w.check_and_mark(5), w.check_and_mark(5)] == [True, False]


def test_out_of_order_within_window():
    w = ReplayWindow(1024)
    assert [w.check_and_mark(s) for s in (10, 7, 7)] == [True, True, False]


def test_older_than_window_rejected():
    w = ReplayWindow(16)
    assert w.check_and_mark(100)
    assert not w.check_and_mark(84)
    assert w.check_and_mark(85)


def test_large_jump_resets_window():
    w = ReplayWindow(16)
    assert [w.check_and_mark(s) for s in (0, 1000, 999, 0)] == [True, True, True, False]


def test_seen_set_stays_bounded():
    w = ReplayWindow(16)
    for s in range(10_000):
        w.check_and_mark(s)
    assert len(w._seen) <= 16


def test_uint64_max():
    w = ReplayWindow(1024)
    assert [w.check_and_mark(2**64 - 1), w.check_and_mark(2**64 - 1)] == [True, False]


def test_guard_is_per_publisher():
    g = ReplayGuard(1024)
    assert [g.check_and_mark("a", 1), g.check_and_mark("b", 1), g.check_and_mark("a", 1)] == [True, True, False]
