import pytest

from password_auditor import cli


def test_arquivo_offline(tmp_path, capsys):
    passwords = tmp_path / "senhas.txt"
    passwords.write_text("123456\n\nT9#vQ2!mXp7$Lk4@\n", encoding="utf-8")

    exit_code = cli.main(["--file", str(passwords), "--offline", "--no-color"])
    output = capsys.readouterr().out

    assert exit_code == 1                 # tem uma senha fraca
    assert "Total: 2 senhas | fracas: 1" in output
    assert "123456" not in output         # a senha nunca aparece na tela
    assert "T9#vQ2" not in output


def test_arquivo_so_com_senhas_fortes(tmp_path):
    passwords = tmp_path / "senhas.txt"
    passwords.write_text("correto-cavalo-bateria-grampo\n", encoding="utf-8")
    assert cli.main(["--file", str(passwords), "--offline"]) == 0


def test_arquivo_inexistente(tmp_path, capsys):
    exit_code = cli.main(["--file", str(tmp_path / "nao-existe.txt"), "--offline"])
    assert exit_code == 1
    assert "Não consegui abrir o arquivo" in capsys.readouterr().err


def test_modo_interativo_com_vazamento(monkeypatch, capsys):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: "password")
    monkeypatch.setattr(cli, "check_pwned", lambda password: 9545824)

    exit_code = cli.main(["--no-color"])
    output = capsys.readouterr().out

    assert exit_code == 1
    assert "VAZADA 9.545.824 vezes" in output
    assert "password" not in output.replace("password-auditor", "")


def test_modo_interativo_senha_vazia(monkeypatch):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: "")
    assert cli.main([]) == 1


def test_version(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--version"])
    assert "1.0.0" in capsys.readouterr().out
