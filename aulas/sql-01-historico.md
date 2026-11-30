# Trilha SQL, aula 1: o antivírus ganha memória

## 1. A ideia em uma frase

> Até aqui, o resultado do escaneamento sumia quando o programa fechava. Agora ele fica
> num **banco de dados**, e dá para fazer perguntas sobre o passado.

```
  antes:   escaneia ──► mostra na tela ──► esquece
  agora:   escaneia ──► mostra na tela
                   └──► grava no banco ──► "qual motor mais acusa?"
                                           "esse arquivo já apareceu antes?"
```

## 2. Por que SQLite?

O SQLite é um banco inteiro dentro de **um arquivo**, sem servidor. Já vem com o Python
(`import sqlite3`), e o SQL básico que você aprende nele vale para PostgreSQL e MySQL.

O nosso fica em `C:\Users\<você>\.superav\historico.db`, **fora do projeto**, por dois motivos:
- ele guarda caminhos dos seus arquivos, e este repositório vai para o GitHub;
- o projeto está no OneDrive, e sincronizar um SQLite aberto pode corrompê-lo.

## 3. As tabelas

```
 ┌───────────────┐ 1     N ┌───────────────┐ N     1 ┌────────────┐
 │ escaneamentos │────────►│   analises    │◄────────│  arquivos  │
 │ inicio, fim   │         │ caminho       │         │ sha256     │
 │ alvo, origem  │         │ veredito      │         │ tamanho    │
 └───────────────┘         └───────┬───────┘         └────────────┘
                                 1 │
                                 N ▼
                           ┌───────────────┐ N     1 ┌────────────┐
                           │  resultados   │◄────────│  motores   │
                           │ veredito      │         │ codigo     │
                           │ detalhe       │         │ nome, aula │
                           └───────────────┘         └────────────┘
     vereditos (0 a 4) é usada por analises e por resultados
```

Leia assim: **um** escaneamento tem **várias** análises; cada análise tem **vários**
resultados, um por motor. O esquema comentado está em `superav/sql/esquema.sql`.

### Por que não uma tabela só?

Numa tabela única, o nome do motor e o sha256 se repetiriam em milhares de linhas, e
corrigir um nome exigiria mudar todas. **Normalizar** é guardar cada fato uma vez só e
ligar as tabelas por números (`id`).

Repare na diferença entre `arquivos` e `analises`: o mesmo conteúdo em 3 pastas é
**1 arquivo** (um sha256) e **3 análises** (três caminhos).

## 4. O banco se defende sozinho

| Regra | O que impede |
|---|---|
| `PRIMARY KEY` | duas linhas com o mesmo identificador |
| `UNIQUE` | o mesmo sha256 cadastrado duas vezes |
| `NOT NULL` | um escaneamento sem alvo |
| `CHECK` | uma origem que não seja `manual` ou `tempo_real` |
| `REFERENCES` (chave estrangeira) | um resultado de uma análise que não existe |
| `ON DELETE CASCADE` | sobrar análise órfã quando o escaneamento é apagado |

> ⚠️ **Armadilha do SQLite:** chaves estrangeiras vêm **desligadas**. Por isso o código roda
> `PRAGMA foreign_keys = ON` em toda conexão.

`resultados` usa uma **chave composta**, `(analise_id, motor_id)`: um motor responde no
máximo uma vez por análise.

## 5. SQL injection: o ataque e a defesa

Um atacante escolhe o **nome** do arquivo. E se for `x'); DROP TABLE arquivos;--.txt`?

```
  ❌ f"INSERT ... VALUES ('{caminho}')"        o nome vira PARTE do comando
  ✅ execute("INSERT ... VALUES (?)", (caminho,))   o nome é sempre só um valor
```

Com `?`, o banco recebe comando e valor separados. Existe um teste com esse nome de
arquivo: `test_nome_de_arquivo_malvado_e_so_texto`.

## 6. Transações: tudo ou nada

Gravar um arquivo mexe em três tabelas. Se faltar energia no meio, não pode sobrar uma
análise com metade dos resultados. No Python, `with con:` abre uma **transação**: no fim
dá `COMMIT`; se houver erro, `ROLLBACK`.

É uma transação **por arquivo**: com Ctrl+C no meio, o que já foi analisado fica gravado, e o
escaneamento aparece como `incompleto` (a coluna `fim` ficou `NULL`).

## 7. Duas decisões de projeto

- **O banco nunca derruba o antivírus.** Se ele falhar, aparece um aviso e o scan continua:
  proteger vem antes de anotar.
- **O vigia ignora o próprio banco.** Senão, gravar no banco pode gerar um evento, que gera
  uma análise, que grava no banco...

## 8. Mão na massa

```powershell
.venv\Scripts\Activate.ps1

python -m superav escanear amostras --so-ameacas   # rode duas vezes
python -m superav historico                        # últimos escaneamentos
python -m superav historico ver 1                  # o que foi acusado no nº 1
python -m superav historico motores                # placar dos motores
python -m superav historico reincidentes           # mesmo conteúdo, mais de uma vez
```

As consultas prontas estão em `superav/sql/consultas/`. Para escrever as suas (o banco é
aberto **só para leitura**, então pode errar à vontade):

```powershell
python -m superav sql "SELECT * FROM vereditos"
python -m superav sql "SELECT caminho, veredito FROM analises WHERE veredito >= 3"
python -m superav sql "SELECT m.nome, COUNT(*) AS ameacas FROM resultados r JOIN motores m ON m.id = r.motor_id WHERE r.veredito = 4 GROUP BY m.id, m.nome ORDER BY ameacas DESC"
```

Para não gravar um escaneamento, use `--sem-historico`.

## 9. Exercícios

1. Liste os 5 maiores arquivos já analisados. (Dica: `ORDER BY` e `LIMIT`.)
2. Conte quantas análises existem de cada veredito, mostrando o **nome** dele. (Dica: `JOIN`
   com `vereditos` e `GROUP BY`.)
3. Na consulta `ultimos.sql`, por que é `LEFT JOIN` e não `JOIN`? Escaneie uma pasta vazia e
   compare os dois.
4. Tente `python -m superav sql "DELETE FROM analises"`. O que acontece, e por quê?
5. Desafio: quais arquivos um único motor acusou, enquanto todos os outros passaram? São bons
   candidatos a falso positivo. (Dica: `GROUP BY` na análise e `HAVING`.)

**Próxima da trilha → SQL 2: consultas de verdade (subconsultas, CTE e funções de janela).**
