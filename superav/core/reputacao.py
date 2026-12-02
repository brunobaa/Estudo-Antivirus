"""Reputação online (Aula 11): perguntar ao VirusTotal o que ~70 antivírus
acham de um arquivo, mandando só o HASH dele.

    nosso PC                                       VirusTotal
  ┌──────────────────────┐   GET /api/v3/files/<sha256>   ┌───────────────────┐
  │ arquivo.exe          │   cabeçalho x-apikey: <chave>  │ ~70 antivírus já  │
  │   └─► sha256 ────────┼──────────────────────────────► │ analisaram este   │
  │       (64 caracteres)│                                │ hash?             │
  │                      │ ◄──────────────────────────────┼─ 200: "58/72      │
  │                      │      JSON com as estatísticas  │   acusam"         │
  └──────────────────────┘                                │ 404: "nunca vi"   │
                                                          └───────────────────┘
O ARQUIVO nunca sai da máquina. Só o hash, que não dá para "desfazer".

Para não gastar o limite da API gratuita (4 consultas por minuto), as respostas
ficam num cache em ~/.superav/reputacao.json, fora do projeto.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

URL_ARQUIVO = "https://www.virustotal.com/api/v3/files/{}"
INTERVALO_MINIMO = 15.0      # API gratuita: 4 consultas/minuto → 1 a cada 15 s
VALIDADE_CACHE = 24 * 3600   # depois de 1 dia, pergunta de novo (a opinião muda!)
MALICIOSO_A_PARTIR = 5       # quantos antivírus precisam acusar para virar 🚨

# Busca HTTP: recebe (url, cabeçalhos) e devolve (status, corpo). Trocável nos testes.
Buscar = Callable[[str, dict], tuple[int, bytes]]


class ErroReputacao(Exception):
    """Chave inválida, limite estourado, sem internet..."""


@dataclass
class Reputacao:
    sha256: str
    encontrado: bool            # False = o VirusTotal nunca viu este arquivo
    maliciosos: int = 0
    suspeitos: int = 0
    total: int = 0              # quantos antivírus deram opinião
    rotulo: str = ""            # nome sugerido da ameaça (ex: "trojan.emotet")
    nome: str = ""              # nome mais comum do arquivo lá
    consultado_em: float = 0.0


def pasta_superav() -> Path:
    return Path.home() / ".superav"


def chave_api() -> str | None:
    """A chave vem da variável SUPERAV_VT_CHAVE ou do arquivo ~/.superav/virustotal.chave.

    Nunca do código-fonte (iria para o GitHub) nem da linha de comando (fica no
    histórico do terminal e aparece na lista de processos).
    """
    if "SUPERAV_VT_CHAVE" in os.environ:
        # Definida, mesmo VAZIA, ela manda: vazia = reputação desligada (usado nos testes)
        return os.environ["SUPERAV_VT_CHAVE"].strip() or None
    arquivo = pasta_superav() / "virustotal.chave"
    if arquivo.is_file():
        linhas = arquivo.read_text(encoding="utf-8").strip().splitlines()
        return linhas[0].strip() if linhas else None
    return None


def caminho_cache() -> Path:
    valor = os.environ.get("SUPERAV_REPUTACAO_CACHE")
    return Path(valor) if valor else pasta_superav() / "reputacao.json"


def interpretar(sha256: str, resposta: dict, agora: float) -> Reputacao:
    """Transforma o JSON do VirusTotal (formato da API v3) numa Reputacao."""
    atributos = resposta.get("data", {}).get("attributes", {})
    stats = atributos.get("last_analysis_stats", {})
    # "timeout" e "type-unsupported" não são opinião: ficam fora do total
    total = sum(stats.get(k, 0) for k in ("malicious", "suspicious", "undetected", "harmless"))
    classificacao = atributos.get("popular_threat_classification") or {}
    return Reputacao(
        sha256=sha256,
        encontrado=True,
        maliciosos=stats.get("malicious", 0),
        suspeitos=stats.get("suspicious", 0),
        total=total,
        rotulo=classificacao.get("suggested_threat_label", ""),
        nome=atributos.get("meaningful_name", ""),
        consultado_em=agora,
    )


def _buscar_http(url: str, cabecalhos: dict) -> tuple[int, bytes]:
    """A busca de verdade, com a biblioteca padrão (urllib)."""
    pedido = urllib.request.Request(url, headers=cabecalhos)
    try:
        with urllib.request.urlopen(pedido, timeout=15) as resposta:
            return resposta.status, resposta.read()
    except urllib.error.HTTPError as erro:  # 404, 401, 429... também são respostas
        return erro.code, erro.read()
    except (urllib.error.URLError, TimeoutError, OSError) as erro:
        raise ErroReputacao(f"sem conexão com o VirusTotal: {erro}") from erro


class ClienteVT:
    def __init__(
        self,
        chave: str,
        buscar: Buscar = _buscar_http,
        relogio: Callable[[], float] = time.time,
        dormir: Callable[[float], None] = time.sleep,
        intervalo: float = INTERVALO_MINIMO,
        cache: Path | None = None,
        validade: float = VALIDADE_CACHE,
    ):
        self.chave = chave
        self.buscar = buscar
        self.relogio = relogio
        self.dormir = dormir
        self.intervalo = intervalo
        self.cache_path = cache or caminho_cache()
        self.validade = validade
        self._ultima_consulta: float | None = None
        self._cache = self._ler_cache()
        self.consultas_feitas = 0

    # ── cache ────────────────────────────────────────────────────────────────
    def _ler_cache(self) -> dict[str, dict]:
        try:
            return json.loads(self.cache_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {}  # sem cache, ou cache corrompido: começa do zero

    def _gravar_cache(self) -> None:
        try:
            self.cache_path.parent.mkdir(parents=True, exist_ok=True)
            self.cache_path.write_text(json.dumps(self._cache, indent=1), encoding="utf-8")
        except OSError:
            pass  # sem cache não é o fim do mundo: só gasta mais consultas

    def do_cache(self, sha256: str) -> Reputacao | None:
        guardado = self._cache.get(sha256)
        if guardado and self.relogio() - guardado["consultado_em"] < self.validade:
            return Reputacao(**guardado)
        return None

    # ── consulta ─────────────────────────────────────────────────────────────
    def _esperar_vez(self) -> None:
        """Limite de taxa: garante `intervalo` segundos entre duas consultas."""
        if self._ultima_consulta is not None:
            falta = self.intervalo - (self.relogio() - self._ultima_consulta)
            if falta > 0:
                self.dormir(falta)
        self._ultima_consulta = self.relogio()

    def consultar(self, sha256: str) -> Reputacao:
        sha256 = sha256.lower()
        guardado = self.do_cache(sha256)
        if guardado:
            return guardado

        self._esperar_vez()
        status, corpo = self.buscar(URL_ARQUIVO.format(sha256), {"x-apikey": self.chave})
        self.consultas_feitas += 1
        agora = self.relogio()

        if status == 200:
            try:
                reputacao = interpretar(sha256, json.loads(corpo), agora)
            except ValueError as erro:
                raise ErroReputacao("resposta do VirusTotal em formato inesperado") from erro
        elif status == 404:
            reputacao = Reputacao(sha256=sha256, encontrado=False, consultado_em=agora)
        elif status == 401:
            raise ErroReputacao("chave da API recusada (confira SUPERAV_VT_CHAVE)")
        elif status == 429:
            raise ErroReputacao("limite de consultas da API estourado; tente mais tarde")
        else:
            raise ErroReputacao(f"o VirusTotal respondeu com erro HTTP {status}")

        self._cache[sha256] = asdict(reputacao)
        self._gravar_cache()
        return reputacao
