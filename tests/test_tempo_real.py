"""Testes da proteção em tempo real (Aula 9).

Quase todos usam um RELÓGIO DE MENTIRA: em vez de esperar 1 segundo de verdade,
o teste "adianta o relógio" à mão. Assim a lógica de espera é testada em
milissegundos e sem resultados aleatórios. Só um teste usa o watchdog de verdade.

Rodar: python -m unittest discover tests
"""

import os
import shutil
import tempfile
import threading
import time
import unittest
from pathlib import Path

from superav.core import quarentena
from superav.core.motor import Veredito
from superav.core.registro import carregar_motores
from superav.core.tempo_real import Observer, Vigia, deve_ignorar, vigiar

AMOSTRAS = Path(__file__).resolve().parent.parent / "amostras"


class RelogioDeMentira:
    def __init__(self):
        self.agora = 1000.0

    def __call__(self):
        return self.agora

    def avancar(self, segundos):
        self.agora += segundos


class BaseVigia(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.pasta = self.tmp / "vigiada"
        self.pasta.mkdir()
        self.antes = os.environ.get("SUPERAV_QUARENTENA")
        os.environ["SUPERAV_QUARENTENA"] = str(self.tmp / "quarentena")
        self.relogio = RelogioDeMentira()
        self.analisados = []
        self.motores = carregar_motores(["hash", "tipo"])

    def tearDown(self):
        if self.antes is None:
            os.environ.pop("SUPERAV_QUARENTENA", None)
        else:
            os.environ["SUPERAV_QUARENTENA"] = self.antes
        shutil.rmtree(self.tmp, ignore_errors=True)

    def novo_vigia(self, **opcoes):
        return Vigia(self.motores, lambda r, i: self.analisados.append((r, i)),
                     relogio=self.relogio, **opcoes)

    def copiar(self, amostra, nome=None):
        destino = self.pasta / (nome or Path(amostra).name)
        shutil.copy(AMOSTRAS / amostra, destino)
        return destino


class TesteIgnorar(unittest.TestCase):
    def test_downloads_incompletos_e_temporarios(self):
        for nome in ["filme.mp4.crdownload", "iso.part", "x.TMP", "~$relatorio.docx", "a.opdownload"]:
            self.assertTrue(deve_ignorar(Path(nome)), nome)

    def test_arquivos_comuns(self):
        for nome in ["foto.jpg", "setup.exe", "notas.txt", "partitura.pdf"]:
            self.assertFalse(deve_ignorar(Path(nome)), nome)

    def test_pasta_ignorada(self):
        pasta = Path(tempfile.mkdtemp())
        self.assertTrue(deve_ignorar(pasta / "sub" / "a.txt", (pasta,)))
        self.assertFalse(deve_ignorar(Path(tempfile.mkdtemp()) / "a.txt", (pasta,)))


class TesteEspera(BaseVigia):
    def test_so_analisa_depois_de_ficar_quieto(self):
        vigia = self.novo_vigia(espera=1.0)
        arquivo = self.copiar("limpos/ola.txt")
        vigia.notificar(arquivo)
        self.assertEqual(vigia.prontos(), [])        # acabou de mudar: espera
        self.relogio.avancar(0.5)
        self.assertEqual(vigia.prontos(), [])        # meio segundo: ainda não
        self.relogio.avancar(0.6)
        self.assertEqual(vigia.prontos(), [arquivo])  # 1,1 s quieto: pronto

    def test_cada_evento_novo_reinicia_a_contagem(self):
        # Um download gera DEZENAS de eventos "modificado": só analisa quando para
        vigia = self.novo_vigia(espera=1.0)
        arquivo = self.copiar("limpos/ola.txt")
        for _ in range(5):
            vigia.notificar(arquivo)
            self.relogio.avancar(0.8)
            self.assertEqual(vigia.prontos(), [])
        self.relogio.avancar(0.3)
        self.assertEqual(vigia.prontos(), [arquivo])

    def test_muitos_eventos_viram_uma_analise(self):
        vigia = self.novo_vigia(espera=1.0)
        arquivo = self.copiar("limpos/ola.txt")
        for _ in range(20):
            vigia.notificar(arquivo)
        self.relogio.avancar(2)
        vigia.ciclo()
        self.assertEqual(len(self.analisados), 1)

    def test_temporario_nem_entra_na_fila(self):
        vigia = self.novo_vigia()
        vigia.notificar(self.pasta / "video.mp4.crdownload")
        self.assertEqual(vigia.pendentes, {})


class TesteProcessar(BaseVigia):
    def test_detecta_e_avisa(self):
        vigia = self.novo_vigia()
        arquivo = self.copiar("teste/falso-virus.txt")
        relatorio = vigia.processar(arquivo)
        self.assertEqual(relatorio.veredito_final, Veredito.MALICIOSO)
        self.assertTrue(arquivo.exists())  # sem --quarentena, só avisa
        self.assertIsNone(self.analisados[0][1])

    def test_com_quarentena_isola_malicioso(self):
        vigia = self.novo_vigia(usar_quarentena=True)
        arquivo = self.copiar("teste/falso-virus.txt")
        vigia.processar(arquivo)
        self.assertFalse(arquivo.exists())
        item = self.analisados[0][1]
        self.assertIsNotNone(item)
        self.assertIn("tempo real", item.motivo)

    def test_com_quarentena_suspeito_fica(self):
        vigia = self.novo_vigia(usar_quarentena=True)
        arquivo = self.copiar("teste/documento.pdf")  # 🟡 ZIP disfarçado
        vigia.processar(arquivo)
        self.assertTrue(arquivo.exists())
        self.assertEqual(quarentena.listar(), [])

    def test_mesmo_conteudo_nao_e_analisado_duas_vezes(self):
        vigia = self.novo_vigia()
        arquivo = self.copiar("limpos/ola.txt")
        vigia.processar(arquivo)
        vigia.processar(arquivo)
        self.assertEqual(len(self.analisados), 1)
        arquivo.write_bytes(b"conteudo novo")  # mudou de verdade: analisa de novo
        vigia.processar(arquivo)
        self.assertEqual(len(self.analisados), 2)

    def test_arquivo_que_sumiu_e_ignorado(self):
        vigia = self.novo_vigia()
        self.assertIsNone(vigia.processar(self.pasta / "ja-foi-apagado.txt"))
        self.assertEqual(self.analisados, [])

    def test_quarentena_nunca_e_vigiada(self):
        vigia = self.novo_vigia()
        vigia.notificar(quarentena.pasta_quarentena() / "a1b2c3d4.quar")
        self.assertEqual(vigia.pendentes, {})


@unittest.skipUnless(Observer, "precisa do watchdog")
class TesteDeVerdade(BaseVigia):
    def test_arquivo_criado_e_detectado_pelo_watchdog(self):
        detectado = threading.Event()
        vigia = Vigia(self.motores, lambda r, i: (self.analisados.append((r, i)), detectado.set()),
                      usar_quarentena=True, espera=0.3)
        parar = threading.Event()
        fio = threading.Thread(target=vigiar, args=(self.pasta, vigia),
                               kwargs={"parar": parar, "intervalo": 0.05}, daemon=True)
        fio.start()
        time.sleep(0.5)  # dá tempo do observador começar a escutar

        destino = self.copiar("teste/falso-virus.txt", "baixado.txt")
        achou = detectado.wait(timeout=10)
        parar.set()
        fio.join(timeout=5)

        self.assertTrue(achou, "o vigia não detectou o arquivo em 10 segundos")
        relatorio, item = self.analisados[0]
        self.assertEqual(relatorio.veredito_final, Veredito.MALICIOSO)
        self.assertIsNotNone(item)
        self.assertFalse(destino.exists())


if __name__ == "__main__":
    unittest.main()
