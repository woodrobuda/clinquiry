import json

from clinquiry.cli import main


def test_cli_bootstrap_flow(tmp_path, capsys):
    db = str(tmp_path / "cli.sqlite3")
    assert main(["--database", db, "create-user", "--username", "boss", "--role", "admin"]) == 0
    assert main(["--database", db, "seed-demo", "--admin", "boss"]) == 0
    out = capsys.readouterr().out
    assert '"seeded"' in out
    assert main(["--database", db, "create-token", "--actor", "boss", "--role", "admin"]) == 0
    token = capsys.readouterr().out.strip()
    assert len(token) >= 40
    assert main(["--database", db, "list-tokens"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed[0]["actor"] == "boss" and token not in json.dumps(listed)
    assert main(["--database", db, "create-user", "--username", "p9", "--generate-password"]) == 0
    assert "shown once" in capsys.readouterr().out
    assert main(["--database", db, "grant", "--username", "p9", "--patient-id", "1"]) == 0
    assert main(["--database", db, "grant", "--username", "ghost", "--patient-id", "1"]) == 2
    assert main(["--database", db, "revoke-token", "1"]) == 0


def test_serve_refuses_public_plain_http(tmp_path, capsys):
    db = str(tmp_path / "s.sqlite3")
    assert main(["--database", db, "serve", "--host", "0.0.0.0"]) == 2  # noqa: S104 - asserting refusal
    assert "requires" in capsys.readouterr().err
