# password-auditor

[![Testes](https://github.com/yagosturmerdev/password-auditor/actions/workflows/tests.yml/badge.svg)](https://github.com/yagosturmerdev/password-auditor/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Licença](https://img.shields.io/badge/licen%C3%A7a-MIT-green)

Ferramenta de linha de comando em Python que **avalia a força de senhas** e **checa se elas já apareceram em vazamentos**, usando a API Pwned Passwords do [Have I Been Pwned](https://haveibeenpwned.com/Passwords).

O ponto principal: **a senha nunca sai do seu computador**. A checagem de vazamento usa a técnica de *k-anonymity*, explicada abaixo.

> [English version below](#english)

## O que ele faz

- Dá uma nota de 0 a 100 e um nível (fraca, razoável, boa, forte)
- Estima a entropia da senha em bits
- Detecta senhas comuns, palavras óbvias, sequências (`123`, `abc`, `qwe`) e repetições (`aaa`)
- Diz exatamente o que falta para a senha melhorar
- Consulta quantas vezes a senha apareceu em vazamentos conhecidos, sem enviar a senha
- Audita um arquivo local com várias senhas (uma por linha), sem nunca imprimir as senhas na tela
- Devolve código de saída `1` quando encontra senha fraca ou vazada, então dá para usar em scripts e CI
- Zero dependências externas: só a biblioteca padrão do Python

## Instalação

Precisa de Python 3.10 ou mais novo.

```bash
git clone https://github.com/yagosturmerdev/password-auditor.git
cd password-auditor
pip install -e .
```

## Como usar

Auditar uma senha (o que você digita não aparece na tela):

```bash
password-auditor
```

Exemplo com a senha `Flamengo2024` (rodando com `--offline`):

```text
Digite a senha para auditar:

Nota:     59/100 [############--------] razoável
Tamanho:  12 caracteres
Entropia: ~71.5 bits
Usa:      minúsculas, maiúsculas, números

O que melhorar:
  - Evite palavras óbvias como 'senha', 'admin' ou nomes de time.
  - Adicione símbolos.
```

Sem o `--offline`, aparece também a linha `Vazamentos:` com o resultado do Have I Been Pwned.

Auditar um arquivo local, uma senha por linha:

```bash
password-auditor --file examples/senhas-exemplo.txt --offline
```

```text
Linha  Nota   Nível      Vazamentos
1      0      fraca      -
2      0      fraca      -
3      59     razoável   -
4      100    forte      -
5      100    forte      -

Total: 5 senhas | fracas: 2
```

Sem o `--offline`, a coluna "Vazamentos" mostra quantas vezes cada senha apareceu no Have I Been Pwned, e o resumo ganha o total de vazadas.

Outras opções:

| Opção | O que faz |
|---|---|
| `--file`, `-f` | audita um arquivo local com uma senha por linha |
| `--offline` | não consulta o Have I Been Pwned (só a análise local) |
| `--no-color` | desliga as cores no terminal |
| `--version` | mostra a versão |

Também roda sem instalar: `python -m password_auditor`.

## Como funciona a checagem de vazamento (k-anonymity)

Mandar sua senha para um site para "ver se vazou" seria justamente o tipo de coisa que causa vazamento. Por isso a API Pwned Passwords usa *k-anonymity*:

1. O programa calcula o hash SHA-1 da senha. Para `password`, fica `5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8`.
2. Só os **5 primeiros caracteres** (`5BAA6`) são enviados para a API.
3. A API responde com **todos** os hashes vazados que começam com `5BAA6`, que costumam ser centenas, cada um com o número de vezes que apareceu.
4. O programa procura o resto do hash (`1E4C9B93...`) nessa lista, **no seu computador**.

```text
 Seu computador                                  api.pwnedpasswords.com
 ─────────────                                   ──────────────────────
 senha ─► SHA-1 ─► 5BAA6 | 1E4C9B93F3F0...
                     │
                     └──── GET /range/5BAA6 ───────────►
                                                  centenas de sufixos
                     ◄──── 003D68EB55068C33ACE09...:3 ─┘
                           1E4C9B93F3F0682250B6...:N
                           ...
 procura 1E4C9B93F3F0... na lista ─► "vazada N vezes"
```

O servidor nunca sabe qual senha foi testada: ele só vê um prefixo compartilhado por centenas de senhas diferentes. Além disso, o programa envia o cabeçalho `Add-Padding: true`, que faz a API misturar respostas falsas para que nem o tamanho da resposta revele algo.

## Como funciona a nota

1. **Tipos de caractere:** minúsculas (26), maiúsculas (26), números (10) e símbolos (33). A soma é o tamanho do "alfabeto".
2. **Entropia:** `tamanho da senha × log2(alfabeto)`. Cada bit a mais dobra o trabalho de um ataque de força bruta.
3. **Nota base:** 80 bits ou mais vale 100; abaixo disso é proporcional.
4. **Penalidades:** senha da lista das mais usadas zera a nota; palavra óbvia dentro da senha tira 30; sequência tira 15; repetição tira 10; menos de 8 caracteres limita a nota a 30.

A estimativa é propositalmente simples e conservadora. Para uma análise mais sofisticada de padrões, veja o [zxcvbn](https://github.com/dropbox/zxcvbn).

## Estrutura do projeto

```text
password_auditor/
  strength.py   análise local de força (entropia, padrões, dicas)
  pwned.py      checagem no Have I Been Pwned via k-anonymity
  cli.py        interface de linha de comando
tests/          testes com pytest (a rede é simulada, os testes não acessam a internet)
```

## Rodando os testes

```bash
pip install -e ".[dev]"
pytest -v
```

Os testes rodam automaticamente no GitHub Actions a cada push, em Python 3.10 a 3.13.

## Aviso

Use apenas com senhas suas ou com autorização. Não guarde arquivos de senhas reais em texto puro além do tempo necessário para a auditoria, e nunca suba esses arquivos para o GitHub (o `.gitignore` já bloqueia `senhas*.txt` e `passwords*.txt`).

## Como foi feito

Este projeto nasceu do validador de senhas do meu plano de estudos de cibersegurança. A primeira versão (estrutura, análise de força, checagem no Have I Been Pwned, testes e CI) foi criada com auxílio de IA (Claude), que gerou e automatizou boa parte do código. Estou estudando cada parte e adicionando melhorias por conta própria:

- [ ] Mais senhas comuns brasileiras na lista de senhas óbvias
- [x] Detecção de ano no fim da senha (ex: `Joao2024`)
- [ ] Detecção de leetspeak (ex: `s3nh4`)
- [ ] Gerador de senha forte com o módulo `secrets` (`--gerar`)

## Licença

[MIT](LICENSE)

---

## English

**password-auditor** is a Python CLI that scores password strength and checks whether a password appears in known data breaches, using the Have I Been Pwned Pwned Passwords API.

- Strength score (0 to 100), entropy estimate, detection of common passwords, sequences and repeats, and concrete tips
- Breach check with **k-anonymity**: only the first 5 characters of the password's SHA-1 hash are sent; the match happens locally, so the password never leaves your machine
- Audit a local file (one password per line) without ever printing the passwords
- Exits with code `1` when it finds a weak or breached password, so it works in scripts and CI
- No third-party dependencies; tested with pytest on Python 3.10 to 3.13 via GitHub Actions

```bash
pip install -e .
password-auditor                      # prompts for a password (hidden input)
password-auditor --file passwords.txt # audits a local file
password-auditor --offline            # skips the breach check
```

The CLI output is in Portuguese.

**How it was made:** the first version was built with AI assistance (Claude); the improvements listed in "Como foi feito" are being added by me.
