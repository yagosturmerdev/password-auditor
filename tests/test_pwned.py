from password_auditor.pwned import check_pwned, count_in_response, sha1_hex, split_hash

# SHA-1 de "password" (valor conhecido e documentado pelo próprio HIBP)
PASSWORD_SHA1 = "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8"


def test_sha1_conhecido():
    assert sha1_hex("password") == PASSWORD_SHA1


def test_split_hash_manda_so_5_caracteres():
    prefix, suffix = split_hash("password")
    assert prefix == "5BAA6"
    assert len(prefix) == 5
    assert prefix + suffix == PASSWORD_SHA1


def test_count_in_response_encontra_o_sufixo():
    response = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\n"
    assert count_in_response("1E4C9B93F3F0682250B6CF8331B7EE68FD8", response) == 9545824


def test_count_in_response_nao_encontra():
    response = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n"
    assert count_in_response("1E4C9B93F3F0682250B6CF8331B7EE68FD8", response) == 0


def test_check_pwned_nunca_envia_a_senha():
    """A função de rede só pode receber o prefixo de 5 caracteres."""
    received = []

    def fake_fetch(prefix):
        received.append(prefix)
        return "1E4C9B93F3F0682250B6CF8331B7EE68FD8:42"

    assert check_pwned("password", fetch=fake_fetch) == 42
    assert received == ["5BAA6"]
    assert "password" not in received[0]


def test_check_pwned_ignora_padding():
    """Linhas de padding têm contagem 0 e não devem virar falso positivo."""
    def fake_fetch(prefix):
        return "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\r\n"

    assert check_pwned("uma senha qualquer", fetch=fake_fetch) == 0


def test_check_pwned_sem_internet_devolve_none():
    def broken_fetch(prefix):
        raise OSError("sem internet")

    assert check_pwned("password", fetch=broken_fetch) is None
