"""Testes do histórico em banco de dados (trilha SQL, aula 1).

A variável SUPERAV_BANCO aponta para um banco descartável em pasta temporária:
nenhum teste toca no seu histórico de verdade.

Rodar: python -m unittest discover tests
"""

import contextlib
import io
import os
import shutil
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

from superav import cli
from superav.core import historico as h
from superav.core.motor import Motor, Resultado, Veredito
from superav.core.registro import carregar_motores
from superav.core.scanner import RelatorioArquivo, escanear_arquivo
from superav.core.tempo_real import Vigia

AMOSTRAS = Path(__file__).resolve().parent.parent / "amostras"


class BaseHistorico(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.banco = self.tmp / "pasta com espaço #1" / "historico.db"
        ambiente = mock.patch.dict(os.environ, {
            "SUPERAV_BANCO": str(self.banco), "SUPERAV_QUARENTENA": str(self.tmp / "quarentena")})
        ambiente.start()
        self.addCleanup(ambiente.stop)
        self.alvo = self.tmp / "alvo"
        self.alvo.mkdir()
        self.motores = carregar_motores(["hash", "tipo"])

    def copiar(self, amostra, nome=None):
        destino = self.alvo / (nome or Path(amostra).name)
        shutil.copy(AMOSTRAS / amostra, destino)
        return destino

    def novo(self, origem="manual", motores=None):
        hist = h.Historico(self.alvo, origem, motores or self.motores)
        self.addCleanup(hist.fechar)
        return hist

    def sql(self, comando, *parametros):
        with closing(sqlite3.connect(self.banco)) as con:
            return con.execute(comando, parametros).fetchall()

    def rodar(self, *argumentos):
        saida, erros = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(saida), contextlib.redirect_stderr(erros):
            codigo = cli.main(list(argumentos))
        return codigo, saida.getvalue(), erros.getvalue()


class TesteEsquema(BaseHistorico):
    def test_vereditos_iguais_aos_do_programa(self):
        self.novo()
        self.assertEqual(dict(self.sql("SELECT id, nome FROM vereditos")),
                         {int(v): v.name for v in Veredito})

    def test_abrir_de_novo_nao_apaga_nem_duplica(self):
        self.novo().fechar()
        self.novo().fechar()
        self.assertEqual(self.sql("SELECT COUNT(*) FROM escaneamentos"), [(2,)])
        self.assertEqual(self.sql("SELECT COUNT(*) FROM motores"), [(2,)])

    def test_chave_estrangeira_ligada(self):
        hist = self.novo()
        with self.assertRaises(sqlite3.IntegrityError):
            hist.con.execute("INSERT INTO resultados VALUES (999, 1, 2, '')")

    def test_check_recusa_origem_invalida(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.novo(origem="qualquer coisa")

    def test_apagar_escaneamento_apaga_em_cascata(self):
        hist = self.novo()
        hist.gravar(escanear_arquivo(self.copiar("limpos/ola.txt"), self.motores, com_hash=True))
        with hist.con:
            hist.con.execute("DELETE FROM escaneamentos")
        self.assertEqual(self.sql("SELECT COUNT(*) FROM analises"), [(0,)])
        self.assertEqual(self.sql("SELECT COUNT(*) FROM resultados"), [(0,)])
        self.assertEqual(self.sql("SELECT COUNT(*) FROM arquivos"), [(1,)])  # o conteúdo continua conhecido

    def test_banco_de_versao_futura_e_recusado(self):
        self.novo().fechar()
        with closing(sqlite3.connect(self.banco)) as con:
            con.execute("PRAGMA user_version = 99")
        with self.assertRaises(h.ErroHistorico):
            h.conectar()


class TesteGravar(BaseHistorico):
    def test_mesmo_conteudo_em_dois_lugares_e_um_arquivo_so(self):
        hist = self.novo()
        for nome in ("a.txt", "b.txt"):
            hist.gravar(escanear_arquivo(self.copiar("limpos/ola.txt", nome), self.motores, com_hash=True))
        self.assertEqual(self.sql("SELECT COUNT(*) FROM arquivos"), [(1,)])
        self.assertEqual(self.sql("SELECT COUNT(*) FROM analises"), [(2,)])
        self.assertEqual(self.sql("SELECT COUNT(*) FROM resultados"), [(4,)])  # 2 análises x 2 motores

    def test_nome_de_arquivo_malvado_e_so_texto(self):
        nome = "x'); DROP TABLE arquivos;--.txt"
        hist = self.novo()
        hist.gravar(escanear_arquivo(self.copiar("limpos/ola.txt", nome), self.motores, com_hash=True))
        self.assertTrue(self.sql("SELECT caminho FROM analises")[0][0].endswith(nome))
        self.assertEqual(self.sql("SELECT COUNT(*) FROM arquivos"), [(1,)])

    def test_nome_com_unicode_invalido(self):
        hist = self.novo()
        relatorio = RelatorioArquivo(Path("ruim\ud800.txt"), [(self.motores[0], Resultado.limpo("ok"))])
        hist.gravar(relatorio)
        self.assertEqual(self.sql("SELECT COUNT(*) FROM analises"), [(1,)])

    def test_arquivo_que_nao_abre_fica_sem_conteudo(self):
        hist = self.novo()
        hist.gravar(escanear_arquivo(self.alvo / "sumiu.txt", self.motores, com_hash=True))
        self.assertEqual(self.sql("SELECT arquivo_id, veredito FROM analises"), [(None, int(Veredito.ERRO))])

    def test_motor_pendente_nao_vira_resultado(self):
        class Futuro(Motor):
            id, nome, aula, pronto = "futuro", "Futuro", 99, False

            def analisar(self, arquivo):
                raise NotImplementedError

        motores = [*self.motores, Futuro()]
        hist = self.novo(motores=motores)
        hist.gravar(escanear_arquivo(self.copiar("limpos/ola.txt"), motores, com_hash=True))
        self.assertEqual(self.sql("SELECT COUNT(*) FROM resultados"), [(2,)])

    def test_transacao_tudo_ou_nada(self):
        hist = self.novo()
        relatorio = escanear_arquivo(self.copiar("limpos/ola.txt"), self.motores, com_hash=True)
        relatorio.resultados.append(relatorio.resultados[0])  # motor repetido: viola a chave composta
        with self.assertRaises(sqlite3.IntegrityError):
            hist.gravar(relatorio)
        for tabela in ("analises", "resultados", "arquivos"):
            self.assertEqual(self.sql(f"SELECT COUNT(*) FROM {tabela}"), [(0,)], tabela)

    def test_hash_e_opcional(self):
        caminho = self.copiar("limpos/ola.txt")
        self.assertIsNone(escanear_arquivo(caminho, self.motores).sha256)
        self.assertEqual(len(escanear_arquivo(caminho, self.motores, com_hash=True).sha256), 64)


class TesteLinhaDeComando(BaseHistorico):
    def escanear(self, *extras):
        return self.rodar("escanear", str(self.alvo), "--motores", "hash,tipo", *extras)

    def test_escanear_grava_e_mantem_o_codigo_de_saida(self):
        self.copiar("teste/falso-virus.txt")
        self.copiar("limpos/ola.txt")
        codigo, _, _ = self.escanear()
        self.assertEqual(codigo, 2)
        self.assertEqual(self.sql("SELECT COUNT(*), SUM(veredito = 4) FROM analises"), [(2, 1)])
        self.assertEqual(self.sql("SELECT origem FROM escaneamentos WHERE fim IS NOT NULL"), [("manual",)])

    def test_sem_historico_nao_cria_o_banco(self):
        self.copiar("limpos/ola.txt")
        self.escanear("--sem-historico")
        self.assertFalse(self.banco.exists())

    def test_alvo_inexistente_nao_vira_linha(self):
        codigo, _, _ = self.rodar("escanear", str(self.tmp / "nao-existe"))
        self.assertEqual(codigo, 3)
        self.assertFalse(self.banco.exists())

    def test_com_quarentena_grava_antes_de_o_arquivo_sumir(self):
        self.copiar("teste/falso-virus.txt")
        self.escanear("--quarentena")
        self.assertEqual(self.sql("SELECT COUNT(arquivo_id) FROM analises"), [(1,)])

    def test_banco_quebrado_nao_derruba_o_escaneamento(self):
        self.copiar("teste/falso-virus.txt")
        self.banco.parent.mkdir(parents=True)
        self.banco.write_bytes(b"isto nao e um banco de dados" * 100)
        codigo, saida, erros = self.escanear()
        self.assertEqual(codigo, 2)  # a detecção continua valendo
        self.assertIn("MALICIOSO", saida)
        self.assertEqual(erros.count("histórico desligado"), 1)

    def test_falha_no_meio_avisa_uma_vez_e_continua(self):
        for nome in ("a.txt", "b.txt", "c.txt"):
            self.copiar("limpos/ola.txt", nome)
        with mock.patch.object(h.Historico, "gravar", side_effect=sqlite3.OperationalError("disk full")):
            codigo, saida, erros = self.escanear()
        self.assertEqual(codigo, 0)
        self.assertIn("Arquivos analisados: 3", saida)
        self.assertEqual(erros.count("histórico desligado"), 1)

    def test_interrompido_fica_incompleto(self):
        self.copiar("limpos/ola.txt")
        with mock.patch("superav.cli.imprimir_arquivo", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.escanear()
        self.assertEqual(self.sql("SELECT fim FROM escaneamentos"), [(None,)])
        self.assertEqual(self.sql("SELECT COUNT(*) FROM analises"), [(1,)])  # o que já foi feito ficou
        _, saida, _ = self.rodar("historico")
        self.assertIn("incompleto", saida)

    def test_consultas_prontas(self):
        self.copiar("teste/falso-virus.txt", "um.txt")
        self.copiar("teste/falso-virus.txt", "dois.txt")
        self.escanear()
        _, saida, _ = self.rodar("historico")
        self.assertIn("completo", saida)
        _, saida, _ = self.rodar("historico", "ver", "1")
        self.assertIn("um.txt", saida)
        _, saida, _ = self.rodar("historico", "motores")
        self.assertIn("hash", saida)
        codigo, saida, _ = self.rodar("historico", "reincidentes")
        self.assertEqual(codigo, 0)
        self.assertIn("1 linha(s)", saida)

    def test_caminho_comprido_mostra_o_nome_do_arquivo(self):
        self.copiar("teste/falso-virus.txt", "nome-que-precisa-aparecer.txt")
        self.escanear()
        _, saida, _ = self.rodar("sql", "SELECT 'C:/' || printf('%.*c', 200, 'x') || caminho AS c FROM analises")
        self.assertIn("nome-que-precisa-aparecer.txt", saida)
        self.assertIn("…", saida)

    def test_escaneamento_de_pasta_vazia_aparece(self):
        self.escanear()
        _, saida, _ = self.rodar("historico")
        self.assertIn("1 linha(s)", saida)

    def test_historico_ver_invalido(self):
        self.escanear()
        self.assertEqual(self.rodar("historico", "ver")[0], 3)
        self.assertEqual(self.rodar("historico", "ver", "999")[0], 3)

    def test_sem_banco_a_mensagem_e_clara(self):
        codigo, _, erros = self.rodar("historico")
        self.assertEqual(codigo, 3)
        self.assertIn("ainda não há histórico", erros)
        self.assertFalse(self.banco.exists())  # consultar não cria nada

    def test_sql_consulta(self):
        self.escanear()
        codigo, saida, _ = self.rodar("sql", "SELECT nome FROM vereditos", "--limite", "2")
        self.assertEqual(codigo, 0)
        self.assertIn("mostrando só 2", saida)

    def test_sql_e_so_leitura(self):
        self.escanear()
        for comando in ("DELETE FROM escaneamentos", "DROP TABLE resultados",
                        "UPDATE escaneamentos SET alvo = 'x'",
                        "SELECT 1; DELETE FROM escaneamentos"):
            codigo, _, erros = self.rodar("sql", comando)
            self.assertEqual(codigo, 3, comando)
            self.assertIn("erro:", erros)
        self.assertEqual(self.sql("SELECT COUNT(*) FROM escaneamentos"), [(1,)])


class TesteTempoReal(BaseHistorico):
    def test_vigia_ignora_o_proprio_banco(self):
        hist = self.novo()
        vigia = Vigia(self.motores, lambda r, i: None, pastas_ignoradas=h.arquivos_do_banco())
        for arquivo in h.arquivos_do_banco():
            vigia.notificar(arquivo)
        self.assertEqual(vigia.pendentes, {})
        vigia.notificar(self.banco.parent / "outro.txt")  # só o banco é ignorado, não a pasta dele
        self.assertEqual(len(vigia.pendentes), 1)
        hist.fechar()

    def test_comando_vigiar_nao_analisa_o_proprio_banco(self):
        # No lugar do watchdog, os eventos são simulados: o resultado não depende
        # de quando (ou se) o sistema avisa que o banco mudou.
        banco = self.alvo / "historico.db"
        arquivo = self.copiar("limpos/ola.txt")

        def vigiar_de_mentira(pasta, vigia, duracao=None):
            vigia.espera = 0
            self.assertTrue(banco.exists())
            for caminho in (*h.arquivos_do_banco(), arquivo):
                vigia.notificar(caminho)
            vigia.ciclo()

        with mock.patch.dict(os.environ, {"SUPERAV_BANCO": str(banco)}),                 mock.patch("superav.core.tempo_real.vigiar", vigiar_de_mentira):
            codigo, _, _ = self.rodar("vigiar", str(self.alvo), "--motores", "hash,tipo")

        self.assertEqual(codigo, 0)
        with closing(sqlite3.connect(banco)) as con:
            caminhos = [Path(c).name for (c,) in con.execute("SELECT caminho FROM analises")]
            origem, fim = con.execute("SELECT origem, fim FROM escaneamentos").fetchone()
        self.assertEqual(caminhos, ["ola.txt"])
        self.assertEqual(origem, "tempo_real")
        self.assertIsNotNone(fim)


if __name__ == "__main__":
    unittest.main()
