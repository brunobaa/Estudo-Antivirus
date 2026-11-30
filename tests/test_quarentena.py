"""Testes da quarentena (Aula 8).

Todos os testes usam pastas temporárias: a variável SUPERAV_QUARENTENA aponta
a quarentena para uma pasta descartável, e os arquivos isolados são CÓPIAS.

Rodar: python -m unittest discover tests
"""

import contextlib
import hashlib
import io
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from superav import cli
from superav.core import quarentena as q

os.environ.setdefault("SUPERAV_BANCO", ":memory:")  # não grava no histórico de verdade

AMOSTRAS = Path(__file__).resolve().parent.parent / "amostras"


class BaseQuarentena(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.pasta_q = self.tmp / "quarentena"
        self.antes = os.environ.get("SUPERAV_QUARENTENA")
        os.environ["SUPERAV_QUARENTENA"] = str(self.pasta_q)

        self.arquivo = self.tmp / "suspeito.txt"
        self.conteudo = b"conteudo de teste com a marca Teste.SuperAV.FalsoVirus"
        self.arquivo.write_bytes(self.conteudo)

    def tearDown(self):
        if self.antes is None:
            os.environ.pop("SUPERAV_QUARENTENA", None)
        else:
            os.environ["SUPERAV_QUARENTENA"] = self.antes
        shutil.rmtree(self.tmp, ignore_errors=True)


class TesteEmbaralhar(unittest.TestCase):
    def test_duas_vezes_volta_ao_original(self):
        for dados in [b"", b"M", b"MZ\x00\x00ola", bytes(range(256)) * 50]:
            self.assertEqual(q.embaralhar(q.embaralhar(dados)), dados)

    def test_muda_os_bytes(self):
        self.assertNotEqual(q.embaralhar(b"MZ programa"), b"MZ programa")

    def test_zeros_no_comeco_nao_se_perdem(self):
        # Armadilha do truque com números: zeros à esquerda "somem" de um int
        dados = b"\x00\x00\x00abc"
        self.assertEqual(len(q.embaralhar(dados)), len(dados))
        self.assertEqual(q.embaralhar(q.embaralhar(dados)), dados)


class TesteIsolar(BaseQuarentena):
    def test_isolar_tira_o_arquivo_do_lugar(self):
        item = q.isolar(self.arquivo, motivo="teste")
        self.assertFalse(self.arquivo.exists())
        self.assertTrue((self.pasta_q / f"{item.id}.quar").exists())
        self.assertTrue((self.pasta_q / f"{item.id}.json").exists())
        self.assertEqual(item.sha256, hashlib.sha256(self.conteudo).hexdigest())
        self.assertEqual(item.motivo, "teste")

    def test_conteudo_guardado_nao_fica_legivel(self):
        item = q.isolar(self.arquivo)
        guardado = (self.pasta_q / f"{item.id}.quar").read_bytes()
        self.assertNotIn(b"Teste.SuperAV.FalsoVirus", guardado)
        self.assertEqual(len(guardado), len(self.conteudo))

    def test_listar_e_buscar(self):
        a = q.isolar(self.arquivo)
        outro = self.tmp / "outro.txt"
        outro.write_bytes(b"outro")
        b = q.isolar(outro)
        self.assertEqual({i.id for i in q.listar()}, {a.id, b.id})
        self.assertEqual(q.buscar(a.id).caminho_original, str(self.arquivo.resolve()))

    def test_isolar_algo_que_nao_existe(self):
        with self.assertRaises(q.ErroQuarentena):
            q.isolar(self.tmp / "nao-existe.txt")

    def test_quarentena_vazia(self):
        self.assertEqual(q.listar(), [])


class TesteRestaurar(BaseQuarentena):
    def test_restaurar_devolve_bytes_identicos(self):
        item = q.isolar(self.arquivo)
        destino = q.restaurar(item.id)
        self.assertEqual(destino, self.arquivo.resolve())
        self.assertEqual(self.arquivo.read_bytes(), self.conteudo)
        self.assertEqual(q.listar(), [])  # saiu da quarentena

    def test_restaurar_em_outro_lugar(self):
        item = q.isolar(self.arquivo)
        novo = self.tmp / "sub" / "restaurado.txt"
        q.restaurar(item.id, destino=novo)
        self.assertEqual(novo.read_bytes(), self.conteudo)

    def test_nao_sobrescreve_sem_forcar(self):
        item = q.isolar(self.arquivo)
        self.arquivo.write_bytes(b"um arquivo novo apareceu no mesmo lugar")
        with self.assertRaises(q.ErroQuarentena):
            q.restaurar(item.id)
        self.assertEqual(len(q.listar()), 1)  # continua na quarentena
        q.restaurar(item.id, forcar=True)
        self.assertEqual(self.arquivo.read_bytes(), self.conteudo)

    def test_copia_adulterada_nao_e_restaurada(self):
        item = q.isolar(self.arquivo)
        quar = self.pasta_q / f"{item.id}.quar"
        dados = bytearray(quar.read_bytes())
        dados[0] ^= 0xFF  # muda 1 byte (lembra do efeito avalanche da Aula 1?)
        quar.write_bytes(bytes(dados))
        with self.assertRaises(q.ErroQuarentena):
            q.restaurar(item.id)
        self.assertFalse(self.arquivo.exists())

    def test_id_inexistente(self):
        with self.assertRaises(q.ErroQuarentena):
            q.restaurar("naoexiste")


class TesteApagar(BaseQuarentena):
    def test_apagar_remove_de_vez(self):
        item = q.isolar(self.arquivo)
        q.apagar(item.id)
        self.assertEqual(q.listar(), [])
        self.assertEqual(list(self.pasta_q.iterdir()), [])
        with self.assertRaises(q.ErroQuarentena):
            q.restaurar(item.id)


class TesteLinhaDeComando(BaseQuarentena):
    def rodar(self, *argumentos):
        saida = io.StringIO()
        with contextlib.redirect_stdout(saida), contextlib.redirect_stderr(io.StringIO()):
            codigo = cli.main(list(argumentos))
        return codigo, saida.getvalue()

    def test_scan_com_quarentena_isola_so_os_maliciosos(self):
        # Copia amostras para uma pasta temporária: o scan com --quarentena REMOVE arquivos
        alvo = self.tmp / "copias"
        alvo.mkdir()
        for nome in ["teste/falso-virus.txt", "teste/documento.pdf", "limpos/ola.txt"]:
            shutil.copy(AMOSTRAS / nome, alvo / Path(nome).name)

        codigo, saida = self.rodar("escanear", str(alvo), "--motores", "hash,tipo", "--quarentena")

        self.assertEqual(codigo, 2)
        self.assertFalse((alvo / "falso-virus.txt").exists())  # 🚨 → isolado
        self.assertTrue((alvo / "documento.pdf").exists())     # 🟡 → fica para o usuário decidir
        self.assertTrue((alvo / "ola.txt").exists())           # ✅ → fica
        itens = q.listar()
        self.assertEqual(len(itens), 1)
        self.assertIn("hash", itens[0].motivo)
        self.assertIn("Enviados para a quarentena: 1", saida)

    def test_scan_sem_a_opcao_nao_mexe_em_nada(self):
        copia = self.tmp / "falso-virus.txt"
        shutil.copy(AMOSTRAS / "teste" / "falso-virus.txt", copia)
        self.rodar("escanear", str(copia), "--motores", "hash")
        self.assertTrue(copia.exists())
        self.assertEqual(q.listar(), [])

    def test_apagar_pede_confirmacao(self):
        item = q.isolar(self.arquivo)
        codigo, saida = self.rodar("quarentena", "apagar", item.id)
        self.assertEqual(codigo, 1)
        self.assertIn("--sim", saida)
        self.assertEqual(len(q.listar()), 1)  # nada foi apagado
        codigo, _ = self.rodar("quarentena", "apagar", item.id, "--sim")
        self.assertEqual(codigo, 0)
        self.assertEqual(q.listar(), [])

    def test_ciclo_completo_pela_linha_de_comando(self):
        codigo, saida = self.rodar("quarentena", "isolar", str(self.arquivo))
        self.assertEqual(codigo, 0)
        item_id = q.listar()[0].id
        _, saida = self.rodar("quarentena", "listar")
        self.assertIn(item_id, saida)
        codigo, _ = self.rodar("quarentena", "restaurar", item_id)
        self.assertEqual(codigo, 0)
        self.assertEqual(self.arquivo.read_bytes(), self.conteudo)


if __name__ == "__main__":
    unittest.main()
