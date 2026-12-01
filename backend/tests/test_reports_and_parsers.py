from pathlib import Path

from app.services.log_collector import parse_linux_auth_lines, parse_uploaded_log_bytes


def test_linux_auth_log_parser():
    sample = Path(__file__).resolve().parents[2] / "sample_logs" / "linux_auth_sample.log"
    events = parse_linux_auth_lines(sample.read_text(encoding="utf-8").splitlines())
    assert len(events) == 9
    failed = [e for e in events if e["event_id"] == "SSH_FAILED"]
    accepted = [e for e in events if e["event_id"] == "SSH_ACCEPTED"]
    sudo_denied = [e for e in events if e["event_id"] == "SUDO_DENIED"]
    assert len(failed) == 6
    assert len(accepted) == 2
    assert len(sudo_denied) == 1


def test_csv_log_parser():
    sample = Path(__file__).resolve().parents[2] / "sample_logs" / "windows_security_sample.csv"
    events = parse_uploaded_log_bytes(sample.name, sample.read_bytes())
    assert len(events) == 9
    assert any(str(e["event_id"]) == "4732" for e in events)
