from common.schedule import Deadlines


def test_deadline_count_and_offsets():
    d = Deadlines(10, 2)
    assert d.count == 20
    assert d.offset_s(5) == 0.5


def test_late_start_skips_missed_deadlines():
    # At 1.05 s, deadlines 0..9 are more than one period (0.1 s) late: skip them, publish k=10.
    assert Deadlines(10, 2).next_due(elapsed_s=1.05, k=0) == (10, 10)


def test_on_time_publishes_next():
    assert Deadlines(10, 2).next_due(elapsed_s=0.31, k=3) == (3, 0)


def test_slightly_late_is_not_skipped():
    # 0.05 s late is within one period: publish it, skip nothing.
    assert Deadlines(10, 2).next_due(elapsed_s=0.35, k=3) == (3, 0)


def test_skip_never_passes_count():
    assert Deadlines(10, 2).next_due(elapsed_s=50.0, k=0) == (20, 20)
