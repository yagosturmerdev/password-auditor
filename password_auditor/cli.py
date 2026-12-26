"""
Interface de linha de comando (CLI).

Modos de uso:
  password-auditor                    -> pede uma senha (sem mostrar na tela)
  password-auditor --file senhas.txt  -> audita um arquivo, uma senha por linha
  password-auditor --offline          -> não consulta o Have I Been Pwned

A senha em si nunca é impressa na tela.
"""

import argparse
import getpass
import sys

from password_auditor import __version__
from password_auditor.pwned import check_pwned
from password_auditor.strength import analyze

# Códigos ANSI para colorir o texto no terminal.
COLORS = {
    "fraca": "\033[91m",     # vermelho
    "razoável": "\033[93m",  # amarelo
    "boa": "\033[96m",       # ciano
    "forte": "\033[92m",     # verde
    "reset": "\033[0m",
}


def paint(text, level, use_color):
    """Pinta o texto com a cor do nível, se a cor estiver ligada."""
    if not use_color:
        return text
    return COLORS[level] + text + COLORS["reset"]


def score_bar(score, width=20):
    """Desenha uma barrinha de progresso, ex: [##########----------]."""
    filled = round(score * width / 100)
    return "[" + "#" * filled + "-" * (width - filled) + "]"


def describe_leak(count):
    """Texto amigável para o resultado do Have I Been Pwned."""
    if count is None:
        return "não consegui consultar (sem internet?)"
    if count == 0:
        return "não encontrada em vazamentos conhecidos"
    return f"VAZADA {count:,} vezes. Não use essa senha.".replace(",", ".")


def audit_single(password, offline, use_color):
    """Mostra o relatório completo de uma senha. Devolve True se ela tiver problema."""
    result = analyze(password)
    level = result["level"]

    print()
    print("Nota:     " + paint(f"{result['score']}/100 {score_bar(result['score'])} {level}", level, use_color))
    print(f"Tamanho:  {result['length']} caracteres")
    print(f"Entropia: ~{result['entropy']} bits")

    used = [name for name, present in result["classes"].items() if present]
    print("Usa:      " + (", ".join(used) if used else "nada"))

    leaks = None
    if not offline:
        leaks = check_pwned(password)
        print("Vazamentos: " + describe_leak(leaks))

    if result["tips"]:
        print()
        print("O que melhorar:")
        for tip in result["tips"]:
            print(f"  - {tip}")

    return level == "fraca" or (leaks is not None and leaks > 0)


def audit_file(path, offline, use_color):
    """Audita um arquivo local com uma senha por linha. Devolve True se achar problema."""
    try:
        with open(path, encoding="utf-8") as file:
            lines = file.read().splitlines()
    except OSError as error:
        print(f"Não consegui abrir o arquivo: {error}", file=sys.stderr)
        return True

    total = 0
    weak = 0
    leaked = 0

    print(f"{'Linha':<7}{'Nota':<7}{'Nível':<11}Vazamentos")
    for number, password in enumerate(lines, start=1):
        if password == "":
            continue  # pula linhas vazias
        total += 1

        result = analyze(password)
        level = result["level"]
        if level == "fraca":
            weak += 1

        leak_text = "-"
        if not offline:
            leaks = check_pwned(password)
            if leaks is None:
                leak_text = "erro"
            elif leaks > 0:
                leaked += 1
                leak_text = f"{leaks} vezes"
            else:
                leak_text = "nenhum"

        # Mostramos só o número da linha, nunca a senha.
        print(f"{number:<7}{result['score']:<7}" + paint(f"{level:<11}", level, use_color) + leak_text)

    print()
    print(f"Total: {total} senhas | fracas: {weak}" + ("" if offline else f" | vazadas: {leaked}"))
    return weak > 0 or leaked > 0


def build_parser():
    """Define os argumentos aceitos pela CLI."""
    parser = argparse.ArgumentParser(
        prog="password-auditor",
        description="Avalia a força de senhas e checa vazamentos no Have I Been Pwned "
                    "usando k-anonymity (a senha nunca sai do seu computador).",
    )
    parser.add_argument("--file", "-f", help="arquivo local com uma senha por linha")
    parser.add_argument("--offline", action="store_true", help="não consulta o Have I Been Pwned")
    parser.add_argument("--no-color", action="store_true", help="desliga as cores no terminal")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv=None):
    """
    Ponto de entrada. Devolve o código de saída:
      0 = tudo certo
      1 = encontrou senha fraca ou vazada (útil para scripts e CI)
    """
    args = build_parser().parse_args(argv)
    use_color = not args.no_color and sys.stdout.isatty()

    if args.file:
        has_problem = audit_file(args.file, args.offline, use_color)
    else:
        # getpass lê a senha sem mostrar o que você digita.
        password = getpass.getpass("Digite a senha para auditar: ")
        if password == "":
            print("Nenhuma senha digitada.", file=sys.stderr)
            return 1
        has_problem = audit_single(password, args.offline, use_color)

    return 1 if has_problem else 0
