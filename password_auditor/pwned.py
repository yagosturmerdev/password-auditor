"""
Checagem de vazamento usando a API Pwned Passwords, do Have I Been Pwned.

A senha NUNCA é enviada pela internet. O truque se chama k-anonymity:

1. Calculamos o hash SHA-1 da senha (ex: "5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8").
2. Mandamos só os 5 primeiros caracteres desse hash ("5BAA6") para a API.
3. A API devolve TODOS os hashes vazados que começam com esses 5 caracteres
   (normalmente centenas), junto com quantas vezes cada um apareceu.
4. Aqui no seu computador, procuramos o resto do hash ("1E4C9B...") nessa lista.

Assim, o servidor nunca sabe qual senha você testou: ele só vê um prefixo
que é compartilhado por centenas de senhas diferentes.
"""

import hashlib
import urllib.request

API_URL = "https://api.pwnedpasswords.com/range/"


def sha1_hex(password):
    """Calcula o hash SHA-1 da senha em hexadecimal maiúsculo."""
    return hashlib.sha1(password.encode("utf-8")).hexdigest().upper()


def split_hash(password):
    """Separa o hash em prefixo (5 caracteres, vai pra API) e sufixo (fica aqui)."""
    full_hash = sha1_hex(password)
    return full_hash[:5], full_hash[5:]


def fetch_range(prefix, timeout=10):
    """
    Pede para a API a lista de hashes que começam com o prefixo.

    O cabeçalho "Add-Padding" faz a API misturar respostas falsas (com
    contagem 0), para que nem o tamanho da resposta revele algo.
    """
    request = urllib.request.Request(
        API_URL + prefix,
        headers={
            "Add-Padding": "true",
            "User-Agent": "password-auditor-cli",
        },
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return response.read().decode("utf-8")


def count_in_response(suffix, response_text):
    """
    Procura o sufixo na resposta da API e devolve quantas vezes vazou.

    Cada linha da resposta tem o formato "SUFIXO:CONTAGEM".
    Se o sufixo não aparecer, a senha não está na base: devolve 0.
    """
    for line in response_text.splitlines():
        if ":" not in line:
            continue
        line_suffix, count = line.strip().split(":")
        if line_suffix.upper() == suffix:
            return int(count)
    return 0


def check_pwned(password, fetch=fetch_range):
    """
    Diz quantas vezes a senha apareceu em vazamentos conhecidos.

    Devolve:
      um número (0 = não encontrada) ou
      None se não foi possível consultar a API (sem internet, por exemplo).

    O parâmetro "fetch" existe para os testes poderem trocar a chamada de
    rede por uma resposta falsa, sem acessar a internet.
    """
    prefix, suffix = split_hash(password)
    try:
        response_text = fetch(prefix)
    except OSError:
        # OSError cobre falta de internet, timeout e erros HTTP do urllib.
        return None
    return count_in_response(suffix, response_text)
