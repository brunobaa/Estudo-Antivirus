"""Conexões de rede suspeitas (Aula 10).

Até agora o antivírus olhava ARQUIVOS. Um malware, depois que roda, quase sempre
precisa da REDE: receber ordens, mandar dados roubados, baixar mais código.
Este módulo lista quem está conversando com quem e procura sinais estranhos.

    processo (PID 4321, app.exe)
         │  socket TCP
         ▼
    192.168.0.10:51234  ─────────────────►  203.0.113.7:4444
    └── IP:porta LOCAL ──┘                  └── IP:porta REMOTO ──┘
                                              │           │
                              está numa lista negra?   porta típica de
                                                       acesso remoto?

A parte que COLETA (psutil, depende da máquina) fica separada da parte que
ANALISA (funções puras), para os testes não dependerem das conexões reais.
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from pathlib import Path

from superav.core.pontuacao import Pontuacao

try:
    import psutil
except ImportError:
    psutil = None

LISTA_IPS = Path(__file__).resolve().parent.parent / "assinaturas" / "ips-ruins.ips"

# Portas que programas legítimos quase nunca usam, mas ferramentas de acesso
# remoto e botnets antigas usam por padrão. Sozinhas, são só um indício.
PORTAS_INCOMUNS = {
    4444: "porta padrão de ferramentas de acesso remoto (ex: Metasploit)",
    1337: "porta 'leet', comum em ferramentas de ataque",
    31337: "porta 'eleet', clássica de backdoors antigos",
    6667: "IRC, usado por botnets antigas para receber ordens",
    5555: "depuração remota do Android (ADB) exposta",
}

# Pastas de onde um programa conversando com a internet é estranho: qualquer
# usuário grava nelas, e é onde downloads e anexos caem
PASTAS_SUSPEITAS = ("\\appdata\\local\\temp\\", "\\downloads\\", "\\windows\\temp\\", "/tmp/")


@dataclass(frozen=True)
class Conexao:
    pid: int | None
    processo: str
    exe: str
    protocolo: str          # "TCP" ou "UDP"
    local_ip: str
    local_porta: int
    remoto_ip: str          # "" quando não há outra ponta (LISTEN ou UDP)
    remoto_porta: int
    estado: str             # ESTABLISHED, LISTEN, TIME_WAIT, NONE (UDP)...


def tipo_de_ip(ip: str) -> str:
    """Classifica um IP usando a biblioteca `ipaddress` (pura aula de Redes!)."""
    if not ip:
        return "nenhum"
    endereco = ipaddress.ip_address(ip.split("%")[0])  # tira o "%interface" do IPv6
    if endereco.is_loopback:
        return "loopback"       # 127.0.0.1 / ::1 → a própria máquina
    if endereco.is_unspecified:
        return "todas"          # 0.0.0.0 / :: → todas as interfaces
    if endereco.is_link_local:
        return "link-local"     # 169.254.x.x / fe80:: → só o enlace local
    if endereco.is_multicast:
        return "multicast"
    if endereco.is_private:
        return "privado"        # 10.x, 172.16-31.x, 192.168.x → rede interna (NAT)
    return "público"            # internet


def carregar_lista(caminho: Path = LISTA_IPS) -> list[tuple[ipaddress._BaseNetwork, str]]:
    """Lê a lista negra: cada linha é um IP ou uma rede CIDR + descrição."""
    redes = []
    if not Path(caminho).exists():
        return redes
    for linha in Path(caminho).read_text(encoding="utf-8").splitlines():
        linha = linha.split("#", 1)[0].strip()
        if not linha:
            continue
        partes = linha.split(maxsplit=1)
        try:
            rede = ipaddress.ip_network(partes[0], strict=False)
        except ValueError:
            continue
        redes.append((rede, partes[1].strip() if len(partes) > 1 else "IP malicioso"))
    return redes


def na_lista(ip: str, lista) -> str | None:
    if not ip:
        return None
    endereco = ipaddress.ip_address(ip.split("%")[0])
    for rede, descricao in lista:
        if endereco.version == rede.version and endereco in rede:
            return f"{rede} ({descricao})"
    return None


def avaliar_processo(conexoes: list[Conexao], lista) -> Pontuacao:
    """Soma os indícios de TODAS as conexões de um mesmo processo."""
    p = Pontuacao()
    vistos: set[str] = set()

    def marcar(pontos, texto):
        if texto not in vistos:  # o mesmo indício em 30 conexões conta uma vez
            vistos.add(texto)
            p.marcar(pontos, texto)

    externas = [c for c in conexoes if tipo_de_ip(c.remoto_ip) == "público"]
    for c in conexoes:
        achado = na_lista(c.remoto_ip, lista)
        if achado:
            marcar(6, f"conversa com IP da lista negra {achado}")
        if c.remoto_ip and c.remoto_porta in PORTAS_INCOMUNS:
            marcar(2, f"porta remota {c.remoto_porta}: {PORTAS_INCOMUNS[c.remoto_porta]}")
        if c.estado == "LISTEN" and c.local_porta in PORTAS_INCOMUNS:
            marcar(3, f"escuta na porta {c.local_porta}: {PORTAS_INCOMUNS[c.local_porta]}")

    exe = (conexoes[0].exe if conexoes else "").lower()
    if externas and any(pasta in exe for pasta in PASTAS_SUSPEITAS):
        marcar(3, f"programa rodando de pasta temporária/Downloads fala com a internet ({len(externas)} conexões)")

    escutando_fora = [c for c in conexoes if c.estado == "LISTEN" and tipo_de_ip(c.local_ip) == "todas"]
    if escutando_fora and exe and any(pasta in exe for pasta in PASTAS_SUSPEITAS):
        marcar(2, "programa de pasta temporária aceita conexões de fora (escuta em 0.0.0.0)")

    p.resumo.update(total=len(conexoes), externas=len(externas))
    return p


def agrupar_por_processo(conexoes: list[Conexao]) -> dict[tuple[int | None, str], list[Conexao]]:
    grupos: dict[tuple[int | None, str], list[Conexao]] = {}
    for c in conexoes:
        grupos.setdefault((c.pid, c.processo), []).append(c)
    return grupos


def coletar() -> list[Conexao]:
    """Lê as conexões reais da máquina (psutil). Depende do sistema."""
    if psutil is None:
        raise RuntimeError("a biblioteca psutil não está instalada (pip install psutil)")
    cache: dict[int, tuple[str, str]] = {}
    conexoes = []
    for s in psutil.net_connections(kind="inet"):
        if s.pid not in cache:
            try:
                proc = psutil.Process(s.pid)
                cache[s.pid] = (proc.name(), proc.exe() or "")
            except (psutil.AccessDenied, psutil.NoSuchProcess, ValueError, TypeError):
                cache[s.pid] = ("(sem permissão)" if s.pid else "(sistema)", "")
        nome, exe = cache[s.pid]
        conexoes.append(Conexao(
            pid=s.pid,
            processo=nome,
            exe=exe,
            protocolo="TCP" if s.type == 1 else "UDP",  # socket.SOCK_STREAM = 1
            local_ip=s.laddr.ip if s.laddr else "",
            local_porta=s.laddr.port if s.laddr else 0,
            remoto_ip=s.raddr.ip if s.raddr else "",
            remoto_porta=s.raddr.port if s.raddr else 0,
            estado=s.status,
        ))
    return conexoes
