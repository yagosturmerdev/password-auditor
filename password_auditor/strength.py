"""
Análise de força de senha.

Tudo aqui roda localmente: nenhuma senha sai do seu computador neste módulo.

A ideia geral:
1. Ver quais tipos de caractere a senha usa (minúsculas, maiúsculas, números, símbolos).
2. Estimar a entropia (quantos "bits de surpresa" a senha tem).
3. Transformar a entropia numa nota de 0 a 100.
4. Tirar pontos por padrões fáceis de adivinhar (senha comum, "123", "aaaa"...).
5. Devolver a nota, o nível e dicas do que melhorar.
"""

import math
import string
from typing import final

# Lista curta das senhas mais usadas (baseada em listas públicas de vazamentos).
# Se a senha for exatamente uma dessas, a nota vai direto para zero.
COMMON_PASSWORDS = [
    "123456", "123456789", "12345678", "12345", "1234567", "1234567890",
    "password", "senha", "senha123", "qwerty", "qwerty123", "abc123",
    "111111", "000000", "123123", "654321", "admin", "admin123",
    "iloveyou", "welcome", "monkey", "dragon", "football", "futebol",
    "flamengo", "corinthians", "palmeiras", "brasil", "princess", "sunshine",
    "letmein", "master", "login", "starwars", "batman", "superman",
    "michael", "charlie", "jesus", "deus", "amor", "teamo", "pokemon",
    "minecraft", "mudar123", "trocar123", "102030", "112233", "123321",
]

# Sequências que aparecem muito em senhas fracas.
SEQUENCES = [
    "0123456789",
    "abcdefghijklmnopqrstuvwxyz",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
]

# Limites de nota para cada nível.
LEVELS = [
    (80, "forte"),
    (60, "boa"),
    (40, "razoável"),
    (0, "fraca"),
]


def character_classes(password):
    """Diz quais tipos de caractere a senha usa."""
    classes = {
        "minúsculas": False,
        "maiúsculas": False,
        "números": False,
        "símbolos": False,
    }
    for char in password:
        if char in string.ascii_lowercase:
            classes["minúsculas"] = True
        elif char in string.ascii_uppercase:
            classes["maiúsculas"] = True
        elif char in string.digits:
            classes["números"] = True
        else:
            # Qualquer outra coisa (!, @, espaço, acento...) conta como símbolo.
            classes["símbolos"] = True
    return classes


def pool_size(classes):
    """
    Tamanho do "alfabeto" que um atacante teria que testar.

    Exemplo: se a senha só tem números, cada posição tem 10 possibilidades.
    Se tem minúsculas e números, são 26 + 10 = 36 possibilidades por posição.
    """
    size = 0
    if classes["minúsculas"]:
        size += 26
    if classes["maiúsculas"]:
        size += 26
    if classes["números"]:
        size += 10
    if classes["símbolos"]:
        size += 33  # símbolos comuns do teclado
    return size


def entropy_bits(password):
    """
    Entropia estimada em bits: tamanho * log2(alfabeto).

    Cada bit dobra o número de tentativas necessárias num ataque de força bruta.
    40 bits = ~1 trilhão de combinações; 80 bits já é muito, muito mais.
    """
    size = pool_size(character_classes(password))
    if size == 0:
        return 0.0
    return len(password) * math.log2(size)


def has_sequence(password, min_length=3):
    """Procura sequências como '123', 'abc' ou 'qwe' (também ao contrário)."""
    text = password.lower()
    for sequence in SEQUENCES:
        # Testa cada pedaço da sequência com o tamanho mínimo.
        for start in range(len(sequence) - min_length + 1):
            piece = sequence[start:start + min_length]
            if piece in text or piece[::-1] in text:
                return True
    return False


def has_repetition(password, min_length=3):
    """Procura o mesmo caractere repetido várias vezes seguidas, como 'aaa'."""
    count = 1
    for i in range(1, len(password)):
        if password[i] == password[i - 1]:
            count += 1
            if count >= min_length:
                return True
        else:
            count = 1
    return False


def contains_common_password(password):
    """Diz se a senha contém uma senha comum dentro dela (ex: 'Senha@2024')."""
    text = password.lower()
    for common in COMMON_PASSWORDS:
        if len(common) >= 4 and common in text:
            return True
    return False


def level_for(score):
    """Converte a nota numérica no nome do nível."""
    for minimum, name in LEVELS:
        if score >= minimum:
            return name
    return "fraca"


def analyze(password):
    """
    Analisa uma senha e devolve um dicionário com o resultado.

    Chaves do dicionário:
      score    -> nota de 0 a 100
      level    -> "fraca", "razoável", "boa" ou "forte"
      entropy  -> entropia estimada em bits
      length   -> tamanho da senha
      classes  -> quais tipos de caractere ela usa
      tips     -> lista de dicas do que melhorar
    """
    classes = character_classes(password)
    entropy = entropy_bits(password)
    tips = []

    # 80 bits ou mais = nota 100. Abaixo disso, proporcional.
    score = min(100, round(entropy * 100 / 80))

    # Penalidades por padrões previsíveis.
    if password.lower() in COMMON_PASSWORDS:
        score = 0
        tips.append("Essa é uma das senhas mais usadas do mundo. Troque por outra.")
    elif contains_common_password(password):
        score -= 30
        tips.append("Evite palavras óbvias como 'senha', 'admin' ou nomes de time.")

    if has_sequence(password):
        score -= 15
        tips.append("Evite sequências como '123', 'abc' ou 'qwe'.")

    if has_repetition(password):
        score -= 10
        tips.append("Evite repetir o mesmo caractere várias vezes seguidas.")

    final = password[-4:] # guarda os últimos 4 caracteres da senha
    if final.isdigit():
       ano = int(final)
       if 1900 <= ano <= 2024:
            score -= 20
            tips.append("Evite usar anos recentes como '2024' no final da senha.")

    # Senha curta nunca passa de "fraca", não importa o resto.
    if len(password) < 8:
        score = min(score, 30)
        tips.append("Use pelo menos 12 caracteres (o tamanho é o que mais ajuda).")
    elif len(password) < 12:
        tips.append("Dá pra melhorar chegando em 12 caracteres ou mais.")

    # Dicas sobre os tipos de caractere que estão faltando.
    for name, present in classes.items():
        if not present:
            tips.append(f"Adicione {name}.")

    # Garante que a nota fica entre 0 e 100.
    score = max(0, min(100, score))

    return {
        "score": score,
        "level": level_for(score),
        "entropy": round(entropy, 1),
        "length": len(password),
        "classes": classes,
        "tips": tips,
    }
