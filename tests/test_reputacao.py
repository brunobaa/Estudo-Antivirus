"""Testes da reputação online (Aula 11).

NENHUM teste acessa a internet: um "VirusTotal de mentira" responde no formato
da API v3 de verdade. O relógio e o "dormir" também são de mentira, então o
limite de 15 segundos entre consultas é testado sem esperar nada.

Rodar: python -m unittest discover tests
"""

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from superav.core import reputacao as rep
from superav.core.motor import Arquivo, Veredito
from superav.motores.reputacao import MotorReputacao, classificar, vale_consultar

# Trava de segurança: o unittest importa TODOS os módulos de teste antes de rodar
# qualquer um, então esta linha vale para a suíte inteira. Mesmo que você tenha
# configurado sua chave de verdade, nenhum teste consulta o VirusTotal.
os.environ["SUPERAV_VT_CHAVE"] = ""

AMOSTRAS = Path(__file__).resolve().parent.parent / "amostras"
SHA_MAU = "a" * 64
SHA_BOM = "b" * 64


def resposta_vt(maliciosos, suspeitos=0, limpos=60, rotulo="", nome=""):
    """Um JSON no mesmo formato que a API v3 do VirusTotal devolve."""
    atributos = {
        "last_analysis_stats": {
            "malicious": maliciosos, "suspicious": suspeitos, "undetected": limpos,
            "harmless": 0, "timeout": 2, "type-unsupported": 5,
        },
        "meaningful_name": nome,
    }
    if rotulo:
        atributos["popular_threat_classification"] = {"suggested_threat_label": rotulo}
    return json.dumps({"data": {"attributes": atributos}}).encode()


class VirusTotalDeMentira:
    def __init__(self, respostas):
        self.respostas = respostas  # sha256 → (status, corpo)
        self.pedidos = []

    def __call__(self, url, cabecalhos):
        self.pedidos.append((url, cabecalhos))
        sha = url.rsplit("/", 1)[-1]
        return self.respostas.get(sha, (404, b'{"error": {"code": "NotFoundError"}}'))


class Relogio:
    def __init__(self):
        self.agora = 1_000_000.0
        self.dormidas = []

    def __call__(self):
        return self.agora

    def dormir(self, segundos):
        self.dormidas.append(round(segundos, 3))
        self.agora += segundos


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.cache = self.tmp / "reputacao.json"
        self.relogio = Relogio()
        self.vt = VirusTotalDeMentira({
            SHA_MAU: (200, resposta_vt(58, limpos=14, rotulo="trojan.teste", nome="fatura.exe")),
            SHA_BOM: (200, resposta_vt(0, limpos=72)),
        })

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def cliente(self, **opcoes):
        return rep.ClienteVT("CHAVE-DE-TESTE", buscar=self.vt, relogio=self.relogio,
                             dormir=self.relogio.dormir, cache=self.cache, **opcoes)


class TesteInterpretar(unittest.TestCase):
    def test_le_as_estatisticas(self):
        r = rep.interpretar(SHA_MAU, json.loads(resposta_vt(58, 2, 12, "trojan.x", "a.exe")), 5.0)
        self.assertEqual((r.maliciosos, r.suspeitos, r.total), (58, 2, 72))
        self.assertEqual((r.rotulo, r.nome, r.consultado_em), ("trojan.x", "a.exe", 5.0))

    def test_timeout_e_tipo_nao_suportado_nao_contam_no_total(self):
        r = rep.interpretar(SHA_BOM, json.loads(resposta_vt(0, limpos=10)), 0)
        self.assertEqual(r.total, 10)  # os 2 timeouts e 5 "não suportado" ficam fora

    def test_resposta_sem_classificacao(self):
        r = rep.interpretar(SHA_BOM, {"data": {"attributes": {}}}, 0)
        self.assertEqual((r.maliciosos, r.total, r.rotulo), (0, 0, ""))


class TesteClassificar(unittest.TestCase):
    def test_faixas(self):
        def veredito(m, s=0):
            return classificar(rep.Reputacao("x", True, m, s, 70)).veredito
        self.assertEqual(veredito(0), Veredito.LIMPO)
        self.assertEqual(veredito(1), Veredito.SUSPEITO)    # 1 antivírus pode ser falso positivo
        self.assertEqual(veredito(4), Veredito.SUSPEITO)
        self.assertEqual(veredito(5), Veredito.MALICIOSO)
        self.assertEqual(veredito(0, s=3), Veredito.SUSPEITO)

    def test_desconhecido_nao_e_garantia(self):
        r = classificar(rep.Reputacao("x", encontrado=False))
        self.assertEqual(r.veredito, Veredito.LIMPO)
        self.assertIn("não prova que é seguro", r.detalhe)


class TesteCliente(Base):
    def test_consulta_manda_so_o_hash_e_a_chave(self):
        r = self.cliente().consultar(SHA_MAU)
        self.assertEqual(r.maliciosos, 58)
        url, cabecalhos = self.vt.pedidos[0]
        self.assertEqual(url, f"https://www.virustotal.com/api/v3/files/{SHA_MAU}")
        self.assertEqual(cabecalhos, {"x-apikey": "CHAVE-DE-TESTE"})

    def test_hash_desconhecido(self):
        r = self.cliente().consultar("c" * 64)
        self.assertFalse(r.encontrado)

    def test_cache_evita_consulta_repetida(self):
        cliente = self.cliente()
        cliente.consultar(SHA_MAU)
        cliente.consultar(SHA_MAU)
        self.assertEqual(len(self.vt.pedidos), 1)
        # e o cache sobrevive entre execuções (fica no arquivo)
        self.cliente().consultar(SHA_MAU)
        self.assertEqual(len(self.vt.pedidos), 1)

    def test_cache_vence_depois_de_um_dia(self):
        cliente = self.cliente()
        cliente.consultar(SHA_MAU)
        self.relogio.agora += 25 * 3600
        cliente.consultar(SHA_MAU)
        self.assertEqual(len(self.vt.pedidos), 2)

    def test_limite_de_taxa_espera_entre_consultas(self):
        cliente = self.cliente()
        cliente.consultar(SHA_MAU)
        self.relogio.agora += 4  # só 4 segundos depois...
        cliente.consultar(SHA_BOM)
        self.assertEqual(self.relogio.dormidas, [11.0])  # ...espera os 11 que faltam

    def test_cache_nao_gasta_limite(self):
        cliente = self.cliente()
        cliente.consultar(SHA_MAU)
        cliente.consultar(SHA_MAU)  # veio do cache: não precisa esperar
        self.assertEqual(self.relogio.dormidas, [])

    def test_erros_da_api(self):
        for status, trecho in [(401, "chave"), (429, "limite"), (500, "HTTP 500")]:
            self.vt.respostas["d" * 64] = (status, b"{}")
            with self.assertRaises(rep.ErroReputacao) as contexto:
                self.cliente().consultar("d" * 64)
            self.assertIn(trecho, str(contexto.exception))

    def test_cache_corrompido_nao_quebra(self):
        self.cache.write_text("isto não é json", encoding="utf-8")
        self.assertEqual(self.cliente().consultar(SHA_MAU).maliciosos, 58)


class TesteChave(unittest.TestCase):
    def setUp(self):
        self.antes = os.environ.get("SUPERAV_VT_CHAVE")

    def tearDown(self):
        os.environ["SUPERAV_VT_CHAVE"] = self.antes if self.antes is not None else ""

    def test_variavel_de_ambiente(self):
        os.environ["SUPERAV_VT_CHAVE"] = "  minha-chave  "
        self.assertEqual(rep.chave_api(), "minha-chave")

    def test_variavel_vazia_desliga_mesmo_com_arquivo(self):
        os.environ["SUPERAV_VT_CHAVE"] = ""
        self.assertIsNone(rep.chave_api())

    def test_arquivo_de_chave(self):
        os.environ.pop("SUPERAV_VT_CHAVE")  # sem a variável, vale o arquivo
        pasta = Path(tempfile.mkdtemp())
        (pasta / "virustotal.chave").write_text("chave-do-arquivo\n", encoding="utf-8")
        original = rep.pasta_superav
        rep.pasta_superav = lambda: pasta
        try:
            self.assertEqual(rep.chave_api(), "chave-do-arquivo")
        finally:
            rep.pasta_superav = original


class TesteMotor(Base):
    def motor(self):
        return MotorReputacao(self.cliente())

    def test_so_consulta_tipos_arriscados(self):
        for nome, consulta in [("teste/foto.jpg.exe", True), ("teste/boleto.pdf", True),
                               ("teste/ofuscado.js", True), ("limpos/ola.ps1", True),
                               ("limpos/ola.txt", False), ("teste/imagem.png", False),
                               ("limpos/notas.csv", False)]:
            self.assertEqual(vale_consultar(Arquivo(AMOSTRAS / nome)), consulta, nome)

    def test_arquivo_de_baixo_risco_nem_sai_da_maquina(self):
        r = self.motor().analisar(Arquivo(AMOSTRAS / "limpos" / "ola.txt"))
        self.assertIn("não consultado", r.detalhe)
        self.assertEqual(self.vt.pedidos, [])

    def test_detecta_pelo_placar(self):
        arquivo = Arquivo(AMOSTRAS / "teste" / "ofuscado.js")
        self.vt.respostas[arquivo.hash()] = (200, resposta_vt(40, rotulo="js.ofuscado"))
        r = self.motor().analisar(arquivo)
        self.assertEqual(r.veredito, Veredito.MALICIOSO)
        self.assertIn("40/100", r.detalhe)

    def test_sem_chave_fica_pendente(self):
        # A trava no topo deste arquivo deixa SUPERAV_VT_CHAVE vazia: "sem chave"
        r = MotorReputacao().analisar(Arquivo(AMOSTRAS / "teste" / "ofuscado.js"))
        self.assertEqual(r.veredito, Veredito.PENDENTE)

    def test_erro_de_api_vira_erro_e_nao_derruba(self):
        arquivo = Arquivo(AMOSTRAS / "teste" / "ofuscado.js")
        self.vt.respostas[arquivo.hash()] = (429, b"{}")
        r = self.motor().analisar(arquivo)
        self.assertEqual(r.veredito, Veredito.ERRO)


if __name__ == "__main__":
    unittest.main()
