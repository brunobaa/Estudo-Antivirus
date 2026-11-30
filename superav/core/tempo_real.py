"""Proteção em tempo real (Aula 9): vigiar uma pasta e analisar cada arquivo
novo no instante em que ele aparece.

    sistema operacional            watchdog              Vigia (nosso código)
  ┌─────────────────────┐   evento   ┌─────────┐ notificar ┌──────────────────────┐
  │ "arquivo criado"    │ ─────────► │ Handler │ ────────► │ pendentes:           │
  │ "arquivo modificado"│            └─────────┘           │  {caminho: horário}  │
  │ "arquivo movido"    │                                  └──────────┬───────────┘
  └─────────────────────┘                     1 s sem eventos novos?  │
                                                                      ▼
                                     7 motores do Módulo 1 ──► veredito
                                                                      │ 🚨 e --quarentena?
                                                                      ▼
                                                           quarentena (Aula 8)

A parte que ESCUTA (watchdog) fica separada da parte que DECIDE (Vigia), para dar
para testar a lógica sem depender de eventos reais nem de esperar o relógio.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable
from pathlib import Path

from superav.core import quarentena
from superav.core.motor import Arquivo, Motor, Veredito
from superav.core.scanner import RelatorioArquivo, escanear_arquivo

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
except ImportError:  # sem watchdog, o resto do antivírus continua funcionando
    FileSystemEventHandler = object
    Observer = None

# Arquivos que ainda estão sendo baixados ou são temporários de outros programas
SUFIXOS_IGNORADOS = (".crdownload", ".part", ".partial", ".download", ".opdownload", ".tmp")
PREFIXOS_IGNORADOS = ("~$", ".~")

AoAnalisar = Callable[[RelatorioArquivo, "quarentena.Item | None"], None]


def deve_ignorar(caminho: Path, pastas_ignoradas: tuple[Path, ...] = ()) -> bool:
    nome = caminho.name.lower()
    if nome.endswith(SUFIXOS_IGNORADOS) or nome.startswith(PREFIXOS_IGNORADOS):
        return True
    resolvido = caminho.resolve()
    return any(resolvido.is_relative_to(p.resolve()) for p in pastas_ignoradas)


class Vigia:
    """Recebe avisos de "arquivo mudou", espera ele ficar quieto e analisa."""

    def __init__(
        self,
        motores: list[Motor],
        ao_analisar: AoAnalisar,
        usar_quarentena: bool = False,
        espera: float = 1.0,
        relogio: Callable[[], float] = time.monotonic,
        pastas_ignoradas: tuple[Path, ...] = (),
    ):
        self.motores = motores
        self.ao_analisar = ao_analisar
        self.usar_quarentena = usar_quarentena
        self.espera = espera
        self.relogio = relogio
        # A própria quarentena nunca é vigiada: senão o antivírus analisaria
        # o que ele mesmo acabou de isolar
        self.pastas_ignoradas = tuple(pastas_ignoradas) + (quarentena.pasta_quarentena(),)
        self.pendentes: dict[Path, float] = {}
        self.vistos: dict[Path, str] = {}  # caminho → sha256 da última análise
        self._trava = threading.Lock()     # o watchdog avisa de OUTRA thread

    def notificar(self, caminho: str | Path) -> None:
        """Chamado a cada evento. Só anota (ou atualiza) o horário."""
        caminho = Path(caminho)
        if deve_ignorar(caminho, self.pastas_ignoradas):
            return
        with self._trava:
            self.pendentes[caminho] = self.relogio()

    def prontos(self) -> list[Path]:
        """Arquivos que ficaram `espera` segundos sem nenhum evento novo."""
        agora = self.relogio()
        with self._trava:
            quietos = [c for c, t in self.pendentes.items() if agora - t >= self.espera]
            for caminho in quietos:
                del self.pendentes[caminho]
        return quietos

    def processar(self, caminho: Path) -> RelatorioArquivo | None:
        if not caminho.is_file():
            return None  # foi apagado ou renomeado antes da análise
        try:
            impressao = Arquivo(caminho).hash()
        except PermissionError:
            self.notificar(caminho)  # outro programa ainda está escrevendo: tenta depois
            return None

        if self.vistos.get(caminho) == impressao:
            return None  # mesmo conteúdo já analisado (evento repetido)

        relatorio = escanear_arquivo(caminho, self.motores, com_hash=True)
        self.vistos[caminho] = impressao

        item = None
        if self.usar_quarentena and relatorio.veredito_final == Veredito.MALICIOSO:
            motivos = [f"{m.id}: {r.detalhe}" for m, r in relatorio.resultados
                       if r.veredito == Veredito.MALICIOSO]
            try:
                item = quarentena.isolar(caminho, motivo="tempo real; " + "; ".join(motivos))
                self.vistos.pop(caminho, None)
            except (quarentena.ErroQuarentena, OSError):
                item = None

        self.ao_analisar(relatorio, item)
        return relatorio

    def ciclo(self) -> list[RelatorioArquivo]:
        """Analisa tudo que já está pronto. Chamado várias vezes por segundo."""
        resultados = [self.processar(c) for c in self.prontos()]
        return [r for r in resultados if r]


class _Ouvinte(FileSystemEventHandler):
    """Traduz os eventos do watchdog para o Vigia."""

    def __init__(self, vigia: Vigia):
        self.vigia = vigia

    def on_created(self, evento):
        if not evento.is_directory:
            self.vigia.notificar(evento.src_path)

    def on_modified(self, evento):
        if not evento.is_directory:
            self.vigia.notificar(evento.src_path)

    def on_moved(self, evento):
        # Navegadores baixam como "arquivo.crdownload" e renomeiam no fim:
        # o que importa é o NOVO nome
        if not evento.is_directory:
            self.vigia.notificar(evento.dest_path)


def vigiar(
    pasta: Path,
    vigia: Vigia,
    duracao: float | None = None,
    parar: threading.Event | None = None,
    intervalo: float = 0.2,
) -> None:
    """Vigia `pasta` (e subpastas) até `duracao` segundos, `parar` ou Ctrl+C."""
    if Observer is None:
        raise RuntimeError("a biblioteca watchdog não está instalada (pip install watchdog)")
    pasta = Path(pasta)
    if not pasta.is_dir():
        raise FileNotFoundError(f"não é uma pasta: {pasta}")

    observador = Observer()
    observador.schedule(_Ouvinte(vigia), str(pasta), recursive=True)
    observador.start()
    inicio = time.monotonic()
    try:
        while not (parar and parar.is_set()):
            if duracao is not None and time.monotonic() - inicio >= duracao:
                break
            vigia.ciclo()
            time.sleep(intervalo)
    finally:
        observador.stop()
        observador.join()
