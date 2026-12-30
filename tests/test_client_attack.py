"""Desktop client end-to-end: demo attacks, and resetting the sandbox between them."""

import time

import pytest
import yaml

from sentinel import incidents
from sentinel.service import AgentService


FILES = 500  # at 100/s at least 5 s: several verdicts, see test_end_to_end.FILES


def _run_attack(service: AgentService, rate: float = 100) -> list[dict]:
    """All incidents of one demo attack. There can be several: on a busy machine
    a verdict may find the attribution ambiguous, and the next one settles it."""
    seen = []
    service.on_incident.append(seen.append)
    service.launch_attack(rate=rate, stealth=False)
    deadline = time.time() + 60
    while (service.attack.running() or not seen) and time.time() < deadline:
        time.sleep(0.1)
    time.sleep(2.0)  # let a verdict in progress finish
    service.on_incident.remove(seen.append)
    assert seen, [vars(r) for r in service.audit.recent(20)]
    return [incidents.get_incident(service.db, i) for i in seen]


def _service(tmp_path, mode="protect", sandbox=None) -> AgentService:
    docs = tmp_path / "Documents"
    docs.mkdir()
    cfg = tmp_path / "data" / "config.yaml"
    cfg.parent.mkdir()
    cfg.write_text(yaml.safe_dump({"watch_paths": [str(docs)], "mitigation": {"enabled": mode == "protect"}}))
    service = AgentService(cfg, sandbox=sandbox, files=FILES)
    service.start()
    return service


def _assert_quiet(service: AgentService) -> None:
    time.sleep(4.0)  # a verdict is recorded about 2 s after the burst
    found = service.audit.recent(20, category="signal") + service.audit.recent(20, category="verdict")
    assert not found, found
    assert service.status()["running"] and service.status()["responding"]


def test_resetting_the_sandbox_raises_no_alert(tmp_path):
    service = _service(tmp_path)
    try:
        service.reset_sandbox()  # creates it
        assert service.attack.sandbox in service.agent.cfg.watch_paths
        time.sleep(1.5)
        service.reset_sandbox()  # rewrites documents the agent was watching
        _assert_quiet(service)
        assert service.attack.state()["plaintext"] == FILES
    finally:
        service.stop()


def test_first_sandbox_in_a_protected_folder_raises_no_alert(tmp_path):
    service = _service(tmp_path, sandbox=tmp_path / "Documents" / "sandbox")
    service.attack.launch = lambda rate, stealth: 0  # only the preparation is of interest
    try:
        service.launch_attack(rate=100, stealth=False)
        _assert_quiet(service)
        assert service.attack.state()["plaintext"] == FILES
    finally:
        service.stop()


def test_failed_or_refused_reset_keeps_the_agent_running(tmp_path):
    service = _service(tmp_path)
    try:
        agent = service.agent
        service.attack.running = lambda: True
        with pytest.raises(RuntimeError, match="attack in progress"):
            service.reset_sandbox()
        assert service.agent is agent
        del service.attack.running

        def fail():
            raise OSError("disk full")
        service.attack.reset = fail
        with pytest.raises(OSError):
            service.reset_sandbox()
        assert service.agent is not None and service.status()["running"]
    finally:
        service.stop()


def test_second_attack_does_not_list_the_reset_files(tmp_path):
    """Watch-only attack, then one in protect mode; the sandbox resets itself."""
    service = _service(tmp_path, mode="watch-only")
    try:
        first = _run_attack(service, rate=200)
        assert all(i["state"] == "alert" for i in first), first
        assert service.attack.state()["plaintext"] == 0
        service.update_config({"mode": "protect"})
        second = _run_attack(service)
        stopped = [i for i in second if i["state"] == "stopped"]
        assert len(stopped) == 1, second
        assert 0 < stopped[0]["files_changed"] < FILES
        on_disk = service.attack.state()["attack"]["encrypted_by_attack"]
        assert abs(stopped[0]["files_changed"] - on_disk) <= 5, (stopped[0]["files_changed"], on_disk)
    finally:
        service.stop()


def test_demo_attack_is_stopped_then_trusted(tmp_path):
    service = _service(tmp_path)
    try:
        found = _run_attack(service)
        stopped = [i for i in found if i["state"] == "stopped"]
        assert len(stopped) == 1, found
        first = stopped[0]
        assert 0 < first["files_changed"] < FILES / 2, "stopped too late"
        assert first["files_changed"] == len(first["affected_files"])
        assert all(str(service.attack.sandbox) in f for f in first["affected_files"])
        assert not any(".sentinel_canary" in f for f in first["affected_files"])
        assert first["stopped_process"]["exe"] and first["stopped_after"] > 0
        on_disk = service.attack.state()["attack"]["encrypted_by_attack"]
        assert on_disk < FILES / 2, "stopped too late"
        assert abs(first["files_changed"] - on_disk) <= 5, (first["files_changed"], on_disk)
        assert service.status()["incident"]["id"] == first["id"]

        service.trust(first["process"])
        time.sleep(1.5)  # new agent: let the I/O sampler take a baseline
        second = _run_attack(service)
        assert all(i["state"] == "alert" for i in second), second  # nothing is ever stopped
        assert any("whitelisted" in i["no_action_reason"] for i in second), second
        assert service.attack.state()["attack"]["returncode"] == 0
    finally:
        service.stop()
