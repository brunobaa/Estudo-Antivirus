"""Quarentena (Aula 8): tirar o arquivo perigoso de circulação, sem destruí-lo.

    arquivo.exe ──1. lê──► bytes ──2. embaralha (XOR)──► a1b2c3d4.quar
         │                   │
         │                   └──3. anota tudo──────────► a1b2c3d4.json
         │                                               (caminho, sha256, motivo...)
         │      4. confere: desembaralha a cópia e compara o sha256
         ▼
    5. só então APAGA o original

Por que embaralhar? Não é para esconder segredo, é para NEUTRALIZAR:
  - o arquivo não abre nem executa por engano (nem tem mais a extensão)
  - outros antivírus e indexadores não "tropeçam" nele de novo
  - nenhum padrão do malware fica visível nos bytes guardados

E por que não apagar direto? Porque antivírus erra (falso positivo, Aula 4).
Na quarentena, o usuário sempre pode RESTAURAR.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

RAIZ_PROJETO = Path(__file__).resolve().parent.parent.parent

# A chave do XOR é pública de propósito: o objetivo é neutralizar, não proteger.
CHAVE = b"SuperAV-quarentena-aula-8"


class ErroQuarentena(Exception):
    """Algo impediu a operação (arquivo some, cópia corrompida, destino ocupado...)."""


@dataclass
class Item:
    id: str
    caminho_original: str
    sha256: str
    tamanho: int
    data: str
    motivo: str


def pasta_quarentena() -> Path:
    """Onde a quarentena fica. A variável SUPERAV_QUARENTENA troca o lugar (usada nos testes)."""
    return Path(os.environ.get("SUPERAV_QUARENTENA", RAIZ_PROJETO / "quarentena"))


def embaralhar(dados: bytes, chave: bytes = CHAVE) -> bytes:
    """XOR byte a byte com a chave repetida. Aplicar 2 vezes devolve o original.

        dado:   0100 1101  ('M')
        chave:  0101 0011  ('S')
        XOR:    0001 1110  ← guardado
        XOR de novo com a mesma chave → 0100 1101 ('M') de volta
    """
    if not dados:
        return b""
    repetida = (chave * (len(dados) // len(chave) + 1))[: len(dados)]
    # Truque de desempenho: XOR de dois números gigantes, em vez de byte a byte
    resultado = int.from_bytes(dados, "big") ^ int.from_bytes(repetida, "big")
    return resultado.to_bytes(len(dados), "big")


FORMATO_ID = re.compile("[0-9a-f]{8}")


def _arquivos_do_item(id_: str) -> tuple[Path, Path]:
    # O id vira parte de um CAMINHO de arquivo. Sem esta checagem, um id como
    # "../../Documentos/x" sairia da pasta da quarentena (path traversal).
    # Importa desde a Aula 12, quando o id passou a chegar pela web.
    if not isinstance(id_, str) or not FORMATO_ID.fullmatch(id_):
        raise ErroQuarentena(f"não existe item com id {id_!r} na quarentena")
    pasta = pasta_quarentena()
    return pasta / f"{id_}.quar", pasta / f"{id_}.json"


def isolar(caminho: Path, motivo: str = "isolado manualmente") -> Item:
    """Move um arquivo para a quarentena. Devolve o registro criado."""
    caminho = Path(caminho).resolve()
    if not caminho.is_file():
        raise ErroQuarentena(f"não é um arquivo: {caminho}")

    dados = caminho.read_bytes()
    item = Item(
        id=uuid.uuid4().hex[:8],
        caminho_original=str(caminho),
        sha256=hashlib.sha256(dados).hexdigest(),
        tamanho=len(dados),
        data=datetime.now().isoformat(timespec="seconds"),
        motivo=motivo,
    )

    pasta_quarentena().mkdir(parents=True, exist_ok=True)
    quar, meta = _arquivos_do_item(item.id)
    quar.write_bytes(embaralhar(dados))
    meta.write_text(json.dumps(asdict(item), ensure_ascii=False, indent=2), encoding="utf-8")

    # Confere ANTES de apagar: se a cópia não voltar idêntica, o original fica onde está
    if hashlib.sha256(embaralhar(quar.read_bytes())).hexdigest() != item.sha256:
        quar.unlink(missing_ok=True)
        meta.unlink(missing_ok=True)
        raise ErroQuarentena("a cópia na quarentena não conferiu; o original NÃO foi apagado")

    caminho.unlink()
    return item


def listar() -> list[Item]:
    pasta = pasta_quarentena()
    if not pasta.is_dir():
        return []
    itens = [Item(**json.loads(p.read_text(encoding="utf-8"))) for p in pasta.glob("*.json")]
    return sorted(itens, key=lambda i: i.data)


def buscar(id_: str) -> Item:
    _, meta = _arquivos_do_item(id_)
    if not meta.exists():
        raise ErroQuarentena(f"não existe item com id {id_} na quarentena")
    return Item(**json.loads(meta.read_text(encoding="utf-8")))


def restaurar(id_: str, destino: Path | None = None, forcar: bool = False) -> Path:
    """Devolve o arquivo ao lugar original (ou a `destino`) e tira da quarentena."""
    item = buscar(id_)
    quar, meta = _arquivos_do_item(id_)
    dados = embaralhar(quar.read_bytes())

    # Integridade: o que vai voltar é EXATAMENTE o que entrou?
    if hashlib.sha256(dados).hexdigest() != item.sha256:
        raise ErroQuarentena("o arquivo na quarentena foi alterado (sha256 não confere); restauração cancelada")

    alvo = Path(destino) if destino else Path(item.caminho_original)
    if alvo.exists() and not forcar:
        raise ErroQuarentena(f"já existe um arquivo em {alvo} (use --forcar para sobrescrever)")

    alvo.parent.mkdir(parents=True, exist_ok=True)
    alvo.write_bytes(dados)
    quar.unlink()
    meta.unlink()
    return alvo


def apagar(id_: str) -> Item:
    """Apaga DE VEZ um item da quarentena. Não tem volta."""
    item = buscar(id_)
    for arquivo in _arquivos_do_item(id_):
        arquivo.unlink(missing_ok=True)
    return item
