"""Desktop client end-to-end: demo attack -> stopped -> trusted -> alert only."""

import time

import yaml

from sentinel import incidents
from sentinel.service import AgentService


def _run_attack(service: AgentService) -> dict:
    seen = []
    service.on_incident.append(seen.append)
    service.launch_attack(rate=100, stealth=False)
    deadline = time.time() + 60
    while (service.attack.running() or not seen) and time.time() < deadline:
        time.sleep(0.1)
    service.on_incident.remove(seen.append)
    assert seen, [vars(r) for r in service.audit.recent(20)]
    return incidents.get_incident(service.db, seen[0])


def test_demo_attack_is_stopped_then_trusted(tmp_path):
    docs = tmp_path / "Documents"
    docs.mkdir()
    cfg = tmp_path / "data" / "config.yaml"
    cfg.parent.mkdir()
    cfg.write_text(yaml.safe_dump({"watch_paths": [str(docs)]}))
    service = AgentService(cfg, files=300)
    service.start()
    try:
        first = _run_attack(service)
        assert first["state"] == "stopped", first
        assert 0 < first["files_changed"] < 300
        assert first["files_changed"] == len(first["affected_files"])
        assert all(str(service.attack.sandbox) in f for f in first["affected_files"])
        assert not any(".sentinel_canary" in f for f in first["affected_files"])
        assert first["stopped_process"]["exe"] and first["stopped_after"] > 0
        on_disk = service.attack.state()["attack"]["encrypted_by_attack"]
        assert abs(first["files_changed"] - on_disk) <= 5, (first["files_changed"], on_disk)
        assert service.status()["incident"]["id"] == first["id"]

        service.trust(first["process"])
        time.sleep(1.5)  # new agent: let the I/O sampler take a baseline
        second = _run_attack(service)
        assert second["state"] == "alert" and "whitelisted" in second["no_action_reason"], second
        assert service.attack.state()["attack"]["returncode"] == 0
    finally:
        service.stop()
