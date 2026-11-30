import json

from conftest import IMPLANT

from phonehome.cli import main


def test_hunt_text_and_json(logs, capsys):
    assert main(["hunt", str(logs["conn"]), str(logs["dns"])]) == 0
    out = capsys.readouterr().out
    assert "BEACON" in out and IMPLANT in out and "every 60" in out
    assert main(["hunt", str(logs["conn"]), "--json", "--only", "beacon"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["events"] == 360 and {f["kind"] for f in data["findings"]} == {"beacon"}


def test_fail_on_findings(logs):
    assert main(["hunt", str(logs["conn"]), "--fail-on-findings"]) == 1
    assert main(["hunt", str(logs["proxy"]), "--fail-on-findings"]) == 0


def test_unknown_detector(logs):
    assert main(["hunt", str(logs["conn"]), "--only", "magic"]) == 2


def test_dga_command(capsys):
    assert main(["dga", "qxzv7kp2mwr9tj4h.com", "wikipedia.org", "bit.ly"]) == 0
    out = capsys.readouterr().out
    assert "DGA?" in out and "ok" in out and "too short" in out


def test_train_and_use_model(tmp_path, capsys):
    words = [
        "cloud",
        "data",
        "shop",
        "news",
        "mail",
        "secure",
        "online",
        "global",
        "smart",
        "media",
    ]
    benign = tmp_path / "benign.txt"
    benign.write_text(
        "\n".join(
            f"{i},{a}{b}.com" for i, (a, b) in enumerate((a, b) for a in words for b in words)
        )
    )
    out = tmp_path / "m.json"
    assert main(["train-dga", str(benign), "-o", str(out)]) == 0 and out.exists()
    capsys.readouterr()
    assert main(["dga", "qxzv7kp2mwr9tj4h.com", "-m", str(out), "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["score"] >= 0.7


def test_train_needs_enough_data(tmp_path):
    small = tmp_path / "s.txt"
    small.write_text("example.com\n")
    assert main(["train-dga", str(small)]) == 2
