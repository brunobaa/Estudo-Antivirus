"""Verificador de laboratório (Aula 13): este ambiente é seguro para estudar uma ameaça?

    ┌──────────────────────── seu PC (hospedeiro) ─────────────────────────┐
    │  arquivos pessoais · senhas · OneDrive · rede de casa                │
    │                                                                      │
    │   ┌──────────── máquina virtual (laboratório) ──────────────┐        │
    │   │  amostra em análise                                     │        │
    │   │  ✗ sem internet   ✗ sem pasta compartilhada            │        │
    │   │  ✓ snapshot limpo para voltar no tempo                  │        │
    │   └─────────────────────────────────────────────────────────┘        │
    └──────────────────────────────────────────────────────────────────────┘

Este módulo só LÊ informações da máquina: fabricante, interfaces de rede, discos
de rede. Nada é alterado. A parte que COLETA (depende da máquina) fica separada da
parte que AVALIA (funções puras), para os testes descreverem máquinas à mão.
"""

from __future__ import annotations

import json
import platform
import socket
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

try:
    import psutil
except ImportError:
    psutil = None

# Pedaços de texto que aparecem no fabricante/modelo quando o "computador" é virtual
MARCAS_DE_VM = {
    "vmware": "VMware",
    "virtualbox": "VirtualBox",
    "innotek": "VirtualBox",
    "qemu": "QEMU/KVM",
    "kvm": "QEMU/KVM",
    "xen": "Xen",
    "parallels": "Parallels",
    "bochs": "Bochs",
    "virtual machine": "Hyper-V",
}

# Sistemas de arquivos de pastas compartilhadas com o hospedeiro
FS_COMPARTILHADOS = {"cifs", "smbfs", "nfs", "nfs4", "vboxsf", "9p", "fuse.vmhgfs-fuse"}

OK, ATENCAO, PERIGO, MANUAL = "✅", "⚠️", "❌", "📝"


@dataclass
class Maquina:
    """O que sabemos sobre a máquina (coletado de verdade ou descrito num teste)."""
    fabricante: str = ""
    modelo: str = ""
    interfaces_ativas: list[str] = field(default_factory=list)  # com IP fora do loopback
    rota_internet: bool = False
    discos_de_rede: list[str] = field(default_factory=list)


@dataclass
class Item:
    estado: str   # ✅ ⚠️ ❌ 📝
    titulo: str
    detalhe: str


def hipervisor(fabricante: str, modelo: str) -> str | None:
    """Qual hipervisor (se algum) aparece no fabricante ou no modelo."""
    texto = f"{fabricante} {modelo}".lower()
    for marca, nome in MARCAS_DE_VM.items():
        if marca in texto:
            return nome
    return None


def avaliar(maquina: Maquina) -> list[Item]:
    """Transforma os fatos sobre a máquina num checklist."""
    itens = []

    vm = hipervisor(maquina.fabricante, maquina.modelo)
    if vm:
        itens.append(Item(OK, "Máquina virtual", f"parece uma VM ({vm})"))
    else:
        quem = " ".join(p for p in (maquina.fabricante, maquina.modelo) if p) or "desconhecido"
        itens.append(Item(PERIGO, "Máquina virtual",
                          f"parece um computador FÍSICO ({quem}): a amostra rodaria no seu PC de verdade"))

    if maquina.rota_internet:
        itens.append(Item(PERIGO, "Sem internet",
                          "existe rota para a internet: a amostra poderia falar com o atacante"))
    else:
        itens.append(Item(OK, "Sem internet", "nenhuma rota para a internet"))

    if not maquina.interfaces_ativas:
        itens.append(Item(OK, "Rede isolada", "nenhuma interface de rede com endereço"))
    elif not maquina.rota_internet:
        itens.append(Item(ATENCAO, "Rede isolada",
                          f"{len(maquina.interfaces_ativas)} interface(s) ativa(s) sem internet: "
                          "confira se é uma rede só do laboratório (host-only/interna)"))
    else:
        itens.append(Item(PERIGO, "Rede isolada",
                          f"{len(maquina.interfaces_ativas)} interface(s) ativa(s): "
                          + ", ".join(maquina.interfaces_ativas[:4])))

    if maquina.discos_de_rede:
        itens.append(Item(PERIGO, "Sem pastas compartilhadas",
                          "pasta compartilhada/disco de rede montado: " + ", ".join(maquina.discos_de_rede)))
    else:
        itens.append(Item(OK, "Sem pastas compartilhadas", "nenhum disco de rede ou pasta compartilhada"))

    # O que não dá para conferir de DENTRO da máquina: fica para você
    itens += [
        Item(MANUAL, "Snapshot limpo", "tire um snapshot ANTES de trazer qualquer amostra"),
        Item(MANUAL, "Área de transferência e arrastar-e-soltar",
             "desligados nas configurações da VM (são uma 'ponte' com o hospedeiro)"),
        Item(MANUAL, "Fora do OneDrive/Git",
             "amostras reais nunca em pastas sincronizadas: elas subiriam para a nuvem"),
    ]
    return itens


def pronto(itens: list[Item]) -> bool:
    """Só é laboratório se nenhum item automático deu ❌."""
    return all(i.estado != PERIGO for i in itens)


# ── coleta (depende da máquina) ──────────────────────────────────────────────

def _fabricante_e_modelo() -> tuple[str, str]:
    sistema = platform.system()
    try:
        if sistema == "Windows":
            saida = subprocess.run(
                ["powershell", "-NoProfile", "-Command",
                 "Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer,Model | ConvertTo-Json -Compress"],
                capture_output=True, text=True, timeout=20,
            ).stdout
            dados = json.loads(saida or "{}")
            return dados.get("Manufacturer") or "", dados.get("Model") or ""
        if sistema == "Linux":
            dmi = Path("/sys/class/dmi/id")
            ler = lambda nome: (dmi / nome).read_text().strip() if (dmi / nome).exists() else ""
            return ler("sys_vendor"), ler("product_name")
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return "", ""


def _tem_rota_para_internet() -> bool:
    """connect() num socket UDP NÃO envia pacote nenhum (UDP não tem handshake):
    só pergunta ao sistema "por qual caminho você mandaria?". Sem rota, dá erro."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 53))
        return not s.getsockname()[0].startswith("127.")
    except OSError:
        return False
    finally:
        s.close()


def coletar() -> Maquina:
    fabricante, modelo = _fabricante_e_modelo()
    ativas, discos = [], []
    if psutil is not None:
        estados = psutil.net_if_stats()
        for nome, enderecos in psutil.net_if_addrs().items():
            if not estados.get(nome) or not estados[nome].isup:
                continue
            ipv4 = [e.address for e in enderecos if e.family == socket.AF_INET]
            if any(not ip.startswith(("127.", "169.254.")) for ip in ipv4):
                ativas.append(nome)
        for p in psutil.disk_partitions(all=True):
            if "remote" in p.opts or p.fstype.lower() in FS_COMPARTILHADOS:
                discos.append(p.device or p.mountpoint)
    return Maquina(fabricante, modelo, ativas, _tem_rota_para_internet(), discos)
