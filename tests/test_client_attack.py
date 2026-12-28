"""Desktop client end-to-end: demo attack -> stopped -> trusted -> alert only."""

import time

import yaml

from sentinel import incidents
from sentinel.service import AgentService


FILES = 500  # at 100/s at least 5 s: several verdicts, see test_end_to_end.FILES


def _run_attack(service: AgentService) -> list[dict]:
    """All incidents of one demo attack. There can be several: on a busy machine
    a verdict may find the attribution ambiguous, and the next one settles it."""
    seen = []
    service.on_incident.append(seen.append)
    service.launch_attack(rate=100, stealth=False)
    deadline = time.time() + 60
    while (service.attack.running() or not seen) and time.time() < deadline:
        time.sleep(0.1)
    time.sleep(2.0)  # let a verdict in progress finish
    service.on_incident.remove(seen.append)
    assert seen, [vars(r) for r in service.audit.recent(20)]
    return [incidents.get_incident(service.db, i) for i in seen]


def test_demo_attack_is_stopped_then_trusted(tmp_path):
    docs = tmp_path / "Documents"
    docs.mkdir()
    cfg = tmp_path / "data" / "config.yaml"
    cfg.parent.mkdir()
    cfg.write_text(yaml.safe_dump({"watch_paths": [str(docs)]}))
    service = AgentService(cfg, files=FILES)
    service.start()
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
