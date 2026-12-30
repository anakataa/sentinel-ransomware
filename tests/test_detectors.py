import os
import sys

import pytest

from sentinel import entropy
from sentinel.entropy import EntropyDetector, sample_file, shannon_entropy
from sentinel.velocity import VelocityDetector


# -- velocity ----------------------------------------------------------------
def test_velocity_rate_counts_events_in_window():
    v = VelocityDetector(threshold=5, window=1.0)
    for i in range(4):
        v.record(10.0 + i * 0.1)
    assert v.rate(10.35) == 4
    assert not v.triggered(10.35)


def test_velocity_triggers_above_threshold():
    v = VelocityDetector(threshold=50, window=1.0)
    for i in range(60):
        v.record(i / 100)  # 60 events in 0.6 s
    assert v.triggered(0.6)


def test_velocity_evicts_old_events():
    v = VelocityDetector(threshold=5, window=1.0)
    for i in range(10):
        v.record(i * 0.01)
    assert v.rate(0.1) == 10
    assert v.rate(5.0) == 0


def test_velocity_rejects_bad_params():
    with pytest.raises(ValueError):
        VelocityDetector(threshold=0)


# -- entropy -----------------------------------------------------------------
def test_entropy_bounds():
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"\x00" * 1000) == 0.0
    assert shannon_entropy(bytes(range(256)) * 16) == pytest.approx(8.0)


def test_entropy_text_vs_random():
    text = ("the quick brown fox jumps over the lazy dog " * 200).encode()
    assert shannon_entropy(text) < 5.0
    assert shannon_entropy(os.urandom(4096)) > 7.9


def test_sample_file_reads_middle(tmp_path):
    f = tmp_path / "x.bin"
    f.write_bytes(b"A" * 1000 + b"B" * 1000 + b"C" * 1000)
    assert sample_file(f, 1000) == b"B" * 1000
    assert sample_file(tmp_path / "missing", 10) is None


class WhileOpen(int):
    """A ``sample_bytes`` that runs ``action`` while ``sample_file`` has the file open."""
    def __rsub__(self, size):
        self.action()
        return size - int(self)


@pytest.mark.parametrize("action", [
    lambda new, old: new.rename(new.with_name("renamed")),
    lambda new, old: new.unlink(),
    lambda new, old: os.replace(new, old),   # how git and many editors save a file
], ids=["rename", "delete", "replace"])
def test_sampling_does_not_block_other_programs(tmp_path, action):
    """Not covered: ``os.replace(old, new)``. Windows never lets it replace a file
    that is open, however it was opened; only a POSIX rename (git 2.48+) can."""
    new, old = tmp_path / "HEAD.lock", tmp_path / "HEAD"
    new.write_bytes(b"new")
    old.write_bytes(b"old")
    size = WhileOpen(4096)
    size.action = lambda: action(new, old)
    assert sample_file(new, size) == b"new"  # None: the action was refused
    assert sorted(p.name for p in tmp_path.iterdir()) != ["HEAD", "HEAD.lock"]


@pytest.mark.skipif(sys.platform != "win32", reason="Windows file sharing")
def test_sampling_releases_the_file(tmp_path, monkeypatch):
    path = tmp_path / "a.bin"
    path.write_bytes(b"data")

    def exclusive():
        """A handle nobody else may share; refused while any other is open."""
        return entropy._kernel32.CreateFileW(str(path), entropy._GENERIC_READ, 0, None, 3, 0, None)

    def fail(*args):
        raise OSError("no descriptor left")

    assert sample_file(path) == b"data"
    for module, name in ((entropy.msvcrt, "open_osfhandle"), (entropy.io, "FileIO")):
        with monkeypatch.context() as m:
            m.setattr(module, name, fail)
            assert sample_file(path) is None
    handle = exclusive()
    assert handle != entropy._INVALID_HANDLE
    try:
        assert sample_file(path) is None     # in use by another program
    finally:
        entropy._kernel32.CloseHandle(handle)
    assert sample_file(path) == b"data"
    assert sample_file(tmp_path) is None     # a folder


def test_entropy_detector_needs_min_files(tmp_path):
    det = EntropyDetector(threshold=7.5, min_files=3, window=5.0)
    for i in range(2):
        p = tmp_path / f"enc{i}"
        p.write_bytes(os.urandom(4096))
        det.observe(p, ts=1.0 + i)
    assert not det.triggered(3.0)
    p = tmp_path / "enc2"
    p.write_bytes(os.urandom(4096))
    det.observe(p, ts=3.0)
    assert det.triggered(3.0)
    assert not det.triggered(20.0)  # hits expire


def test_entropy_detector_ignores_text_and_tiny_files(tmp_path):
    det = EntropyDetector(min_files=1)
    t = tmp_path / "doc.txt"
    t.write_text("hello world " * 500)
    assert det.observe(t) < 5
    tiny = tmp_path / "tiny"
    tiny.write_bytes(os.urandom(100))
    assert det.observe(tiny) is None
    assert not det.triggered()


def test_entropy_same_file_counted_once(tmp_path):
    det = EntropyDetector(min_files=2)
    p = tmp_path / "enc"
    p.write_bytes(os.urandom(4096))
    det.observe(p, ts=1.0)
    det.observe(p, ts=1.1)
    assert det.hit_count(1.2) == 1
