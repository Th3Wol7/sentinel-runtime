import json

import pytest

from sentinel_agent import containers


def test_pid_from_docker():
    out = json.dumps([{"State": {"Pid": 4242, "Running": True}}])
    assert containers._pid_from_docker(out) == 4242


def test_pid_from_docker_not_running():
    assert containers._pid_from_docker(json.dumps([{"State": {"Pid": 0}}])) is None


def test_pid_from_crictl():
    out = json.dumps({"info": {"pid": 777}})
    assert containers._pid_from_crictl(out) == 777


def test_pid_from_cgroup_scan_matches_container_id():
    cid = "abcdef123456"
    cgroups = {
        9: "0::/\n",
        10: f"0::/kubepods/pod-x/{cid}0000\n",
        11: f"0::/docker/{cid}\n",
    }
    # lowest matching pid wins
    assert containers._pid_from_cgroup_scan(cgroups, cid) == 10
    assert containers._pid_from_cgroup_scan(cgroups, "nope") is None


def test_resolve_auto_falls_through_to_working_method():
    calls = []

    def fake_runner(cmd, **kw):
        calls.append(cmd[0])
        if cmd[0] == "docker":
            raise FileNotFoundError("no docker")  # not installed
        if cmd[0] == "crictl":
            class R:  # noqa: D401 - tiny stub
                stdout = json.dumps({"info": {"pid": 555}})
            return R()
        raise AssertionError("unexpected command")

    pid = containers.resolve("poddy", method="auto", runner=fake_runner)
    assert pid == 555
    assert calls == ["docker", "crictl"]  # tried docker first, then crictl


def test_resolve_unknown_raises():
    def fake_runner(cmd, **kw):
        raise FileNotFoundError("missing")

    with pytest.raises(LookupError):
        containers.resolve("x", method="docker", runner=fake_runner)


def test_resolve_rejects_bad_method():
    with pytest.raises(ValueError):
        containers.resolve("x", method="podman")
