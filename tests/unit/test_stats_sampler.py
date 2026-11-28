from controller.stats_sampler import cpu_percent, mem_bytes


def _stats(total, pre_total, system, pre_system, online=4):
    return {
        "cpu_stats": {"cpu_usage": {"total_usage": total}, "system_cpu_usage": system,
                      "online_cpus": online},
        "precpu_stats": {"cpu_usage": {"total_usage": pre_total}, "system_cpu_usage": pre_system},
    }


def test_cpu_percent_from_fixture():
    assert cpu_percent(_stats(3e8, 1e8, 9e9, 5e9)) == 20.0


def test_cpu_percent_none_without_precpu():
    s = _stats(3e8, 1e8, 9e9, 5e9)
    s["precpu_stats"] = {}
    assert cpu_percent(s) is None


def test_cpu_percent_none_when_system_delta_not_positive():
    assert cpu_percent(_stats(3e8, 1e8, 5e9, 5e9)) is None


def test_mem_bytes_cgroup_v2_and_v1():
    assert mem_bytes({"memory_stats": {"usage": 1000, "stats": {"inactive_file": 300}}}) == 700
    assert mem_bytes({"memory_stats": {"usage": 1000, "stats": {"cache": 100}}}) == 900
    assert mem_bytes({"memory_stats": {}}) == 0
