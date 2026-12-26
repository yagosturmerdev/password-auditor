from password_auditor.strength import (
    analyze,
    character_classes,
    entropy_bits,
    has_repetition,
    has_sequence,
    level_for,
)


def test_character_classes_detecta_todos_os_tipos():
    classes = character_classes("aB3!")
    assert classes == {
        "minúsculas": True,
        "maiúsculas": True,
        "números": True,
        "símbolos": True,
    }


def test_character_classes_so_numeros():
    classes = character_classes("2024")
    assert classes["números"] is True
    assert classes["minúsculas"] is False


def test_entropia_senha_vazia_e_zero():
    assert entropy_bits("") == 0


def test_entropia_cresce_com_tamanho():
    assert entropy_bits("abcdefghij") > entropy_bits("abcde")


def test_detecta_sequencias():
    assert has_sequence("minha123")
    assert has_sequence("xyzCBA")      # sequência ao contrário
    assert has_sequence("QWEasd")
    assert not has_sequence("T9#vQ2!m")


def test_detecta_repeticao():
    assert has_repetition("aaab")
    assert not has_repetition("aabba")


def test_senha_comum_tem_nota_zero():
    result = analyze("123456")
    assert result["score"] == 0
    assert result["level"] == "fraca"


def test_senha_com_palavra_comum_e_padrao_e_fraca():
    result = analyze("senha@123")
    assert result["level"] == "fraca"


def test_senha_curta_nunca_passa_de_30():
    result = analyze("Ab1!x")
    assert result["score"] <= 30
    assert any("12 caracteres" in tip for tip in result["tips"])


def test_senha_forte():
    result = analyze("T9#vQ2!mXp7$Lk4@")
    assert result["level"] == "forte"
    assert result["score"] >= 80


def test_frase_senha_longa_e_forte():
    result = analyze("correto-cavalo-bateria-grampo")
    assert result["level"] == "forte"


def test_dica_de_tipo_que_falta():
    result = analyze("somenteletrasminusculas")
    assert "Adicione números." in result["tips"]
    assert "Adicione maiúsculas." in result["tips"]


def test_nota_sempre_entre_0_e_100():
    for password in ["", "a", "aaaaaaaa", "123", "x" * 200]:
        score = analyze(password)["score"]
        assert 0 <= score <= 100


def test_ano_no_final():
    result = analyze("SenhaSegura2024")
    assert result["score"] < 100
    assert any("anos recentes" in tip for tip in result["tips"]) 


def test_niveis():
    assert level_for(95) == "forte"
    assert level_for(65) == "boa"
    assert level_for(45) == "razoável"
    assert level_for(10) == "fraca"
