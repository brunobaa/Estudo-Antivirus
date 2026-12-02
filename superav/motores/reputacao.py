"""Motor: Reputação online (Aula 11).

Consulta o hash do arquivo no VirusTotal, onde ~70 antivírus já deram opinião.

    arquivo ──► é de um tipo arriscado? ──NÃO──► ✅ não consultado (economia + privacidade)
                        │ SIM
                        ▼
                tem chave da API? ──NÃO──► ⏳ pendente (veja a Aula 11)
                        │ SIM
                        ▼
          cache (24 h) ou VirusTotal ──► quantos antivírus acusam?
                                          ≥ 5 ──► 🚨   1-4 ──► 🟡   0 ──► ✅
"""

from __future__ import annotations

from superav.core import reputacao as rep
from superav.core.motor import Arquivo, Motor, Resultado, Veredito
from superav.core.registro import registrar
from superav.motores.scripts import e_script
from superav.motores.tipo import identificar

# Só estes tipos saem da máquina (como hash). Fotos, vídeos e textos pessoais não.
CATEGORIAS_CONSULTADAS = {"executavel", "documento"}  # .exe/.dll/.lnk, PDF, Office antigo


def vale_consultar(arquivo: Arquivo) -> bool:
    real = identificar(arquivo.cabecalho(64))
    if real and real.categoria in CATEGORIAS_CONSULTADAS:
        return True
    if real and real.nome == "arquivo ZIP" and arquivo.caminho.suffix.lower() in {
        ".docm", ".xlsm", ".pptm", ".jar", ".apk", ".zip"
    }:
        return True  # documentos com macro e pacotes que podem conter código
    return e_script(arquivo.caminho.name)


def classificar(reputacao: rep.Reputacao) -> Resultado:
    if not reputacao.encontrado:
        # Desconhecido NÃO quer dizer seguro: malware novo ainda não está lá
        return Resultado.limpo("desconhecido no VirusTotal (isso não prova que é seguro)")
    placar = f"{reputacao.maliciosos}/{reputacao.total} antivírus acusam"
    rotulo = f" ({reputacao.rotulo})" if reputacao.rotulo else ""
    if reputacao.maliciosos >= rep.MALICIOSO_A_PARTIR:
        return Resultado.malicioso(placar + rotulo)
    if reputacao.maliciosos >= 1 or reputacao.suspeitos >= 3:
        return Resultado.suspeito(placar + rotulo + "; poucos acusam, pode ser falso positivo")
    return Resultado.limpo(placar)


@registrar
class MotorReputacao(Motor):
    id = "reputacao"
    nome = "Reputação online"
    aula = 11
    pronto = True

    def __init__(self, cliente: rep.ClienteVT | None = None):
        self._cliente = cliente

    def _cliente_pronto(self) -> rep.ClienteVT | None:
        if self._cliente is None:
            chave = rep.chave_api()
            if chave:
                self._cliente = rep.ClienteVT(chave)
        return self._cliente

    def analisar(self, arquivo: Arquivo) -> Resultado:
        if not vale_consultar(arquivo):
            return Resultado.limpo("não consultado (tipo de arquivo de baixo risco)")
        cliente = self._cliente_pronto()
        if cliente is None:
            return Resultado(Veredito.PENDENTE, "sem chave do VirusTotal (veja a Aula 11)")
        try:
            return classificar(cliente.consultar(arquivo.hash()))
        except rep.ErroReputacao as erro:
            return Resultado(Veredito.ERRO, str(erro))
