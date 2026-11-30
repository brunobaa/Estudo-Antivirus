"""Histórico em banco de dados (trilha SQL, aula 1): o antivírus ganha memória.

    escaneamento ──► RelatorioArquivo ──► Historico.gravar() ──► historico.db (SQLite)
                                                                      │
                        python -m superav historico / sql  ◄──────────┘

O banco fica FORA da pasta do projeto, em ~/.superav/historico.db, porque ele guarda
caminhos dos seus arquivos (não pode ir para o GitHub) e porque pastas sincronizadas
(OneDrive, Dropbox) podem corromper um SQLite aberto.
"""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime
from pathlib import Path

from superav.core.motor import Motor, Veredito
from superav.core.scanner import RelatorioArquivo

PASTA_SQL = Path(__file__).resolve().parent.parent / "sql"
VERSAO_ESQUEMA = 1
NA_MEMORIA = ":memory:"  # banco descartável, some ao fechar (usado nos testes)


class ErroHistorico(Exception):
    """O histórico não existe ou não pode ser usado."""


def caminho_banco() -> Path | str:
    """Onde o banco fica. A variável SUPERAV_BANCO troca o lugar (usada nos testes)."""
    valor = os.environ.get("SUPERAV_BANCO")
    if valor == NA_MEMORIA:
        return NA_MEMORIA
    return Path(valor) if valor else Path.home() / ".superav" / "historico.db"


def arquivos_do_banco() -> tuple[Path, ...]:
    """O banco e os arquivos auxiliares do SQLite. O vigia precisa ignorá-los: senão uma
    gravação no banco pode virar um evento, que vira outra gravação, e assim por diante.
    (Com WAL no Windows os eventos nem costumam chegar; no modo DELETE o laço é real.)"""
    caminho = caminho_banco()
    if caminho == NA_MEMORIA:
        return ()
    return tuple(Path(f"{caminho}{sufixo}") for sufixo in ("", "-wal", "-shm", "-journal"))


def conectar() -> sqlite3.Connection:
    """Abre o banco para gravar e cria as tabelas se for a primeira vez."""
    caminho = caminho_banco()
    if caminho != NA_MEMORIA:
        caminho.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(caminho, timeout=10)
    try:
        con.execute("PRAGMA foreign_keys = ON")     # no SQLite vem DESLIGADO por padrão
        con.execute("PRAGMA journal_mode = WAL")    # quem lê não trava quem grava
        con.execute("PRAGMA synchronous = NORMAL")  # seguro com WAL, e bem mais rápido
        versao = con.execute("PRAGMA user_version").fetchone()[0]
        if versao > VERSAO_ESQUEMA:
            raise ErroHistorico(f"o banco é de uma versão mais nova do programa (esquema {versao})")
        if versao < VERSAO_ESQUEMA:
            con.executescript((PASTA_SQL / "esquema.sql").read_text(encoding="utf-8"))
    except BaseException:
        con.close()
        raise
    return con


def conectar_leitura() -> sqlite3.Connection:
    """Abre o banco só para LEITURA: o próprio SQLite recusa qualquer alteração."""
    caminho = caminho_banco()
    if caminho == NA_MEMORIA or not caminho.is_file():
        raise ErroHistorico("ainda não há histórico; rode um escaneamento primeiro")
    con = sqlite3.connect(caminho.resolve().as_uri() + "?mode=ro", uri=True, timeout=10)
    con.execute("PRAGMA query_only = ON")
    return con


def consulta(nome: str) -> str:
    """Texto de uma consulta pronta de superav/sql/consultas/."""
    return (PASTA_SQL / "consultas" / f"{nome}.sql").read_text(encoding="utf-8")


def _agora() -> str:
    return datetime.now().isoformat(timespec="seconds")


def _texto(valor: object) -> str:
    """O Windows aceita nomes de arquivo com Unicode inválido; o SQLite não."""
    return str(valor).encode("utf-8", "replace").decode("utf-8")


class Historico:
    """Grava UM escaneamento. Uso: criar, gravar() cada relatório, finalizar(), fechar()."""

    def __init__(self, alvo: Path, origem: str, motores: list[Motor]):
        self.con = conectar()
        try:
            with self.con:  # transação: ou grava tudo, ou não grava nada
                # UPSERT: insere o motor; se o código já existe, só atualiza o nome
                self.con.executemany(
                    "INSERT INTO motores (codigo, nome, aula) VALUES (?, ?, ?)"
                    " ON CONFLICT (codigo) DO UPDATE SET nome = excluded.nome, aula = excluded.aula",
                    [(m.id, m.nome, m.aula) for m in motores],
                )
                self.id = self.con.execute(
                    "INSERT INTO escaneamentos (inicio, alvo, origem) VALUES (?, ?, ?)",
                    (_agora(), _texto(Path(alvo).resolve()), origem),
                ).lastrowid
            self._motores = dict(self.con.execute("SELECT codigo, id FROM motores"))
        except BaseException:
            self.con.close()
            raise

    def gravar(self, relatorio: RelatorioArquivo) -> int:
        """Grava a análise de um arquivo e os resultados de todos os motores."""
        # Os "?" são PARÂMETROS: o valor nunca vira parte do comando. É isso que
        # impede SQL injection por um arquivo chamado  x'); DROP TABLE arquivos;--
        with self.con:
            analise = self.con.execute(
                "INSERT INTO analises (escaneamento_id, arquivo_id, caminho, veredito, analisado_em)"
                " VALUES (?, ?, ?, ?, ?)",
                (self.id, self._arquivo_id(relatorio), _texto(Path(relatorio.caminho).absolute()),
                 int(relatorio.veredito_final), _agora()),
            ).lastrowid
            self.con.executemany(
                "INSERT INTO resultados (analise_id, motor_id, veredito, detalhe) VALUES (?, ?, ?, ?)",
                [(analise, self._motores[m.id], int(r.veredito), _texto(r.detalhe))
                 for m, r in relatorio.resultados if r.veredito != Veredito.PENDENTE],
            )
        return analise

    def _arquivo_id(self, relatorio: RelatorioArquivo) -> int | None:
        if relatorio.sha256 is None:
            return None
        self.con.execute(
            "INSERT INTO arquivos (sha256, tamanho) VALUES (?, ?) ON CONFLICT (sha256) DO NOTHING",
            (relatorio.sha256, relatorio.tamanho),
        )
        return self.con.execute(
            "SELECT id FROM arquivos WHERE sha256 = ?", (relatorio.sha256,)
        ).fetchone()[0]

    def finalizar(self) -> None:
        with self.con:
            self.con.execute("UPDATE escaneamentos SET fim = ? WHERE id = ?", (_agora(), self.id))

    def fechar(self) -> None:
        self.con.close()
