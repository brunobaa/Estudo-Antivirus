"""Testes do painel web (Aula 12).

Usam o "cliente de teste" do Flask: as requisições acontecem na memória, sem
abrir porta nenhuma. Além de conferir as páginas, os testes ATACAM o painel:
Host falso, formulário sem token, nome de arquivo com <script>, id com "../".

Rodar: python -m unittest discover tests
"""

import os
import re
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from superav.core import historico, quarentena
from superav.core.motor import Resultado, Veredito
from superav.core.registro import carregar_motores
from superav.core.scanner import RelatorioArquivo

try:
    from superav import painel
    from superav.painel import criar_app
except ImportError:  # sem flask
    criar_app = None

NOME_COM_SCRIPT = "C:/teste/<script>alert('xss')</script>.txt"


@unittest.skipUnless(criar_app and painel.Flask, "precisa do flask")
class BasePainel(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.banco = self.tmp / "historico.db"
        self.ambiente = mock.patch.dict(os.environ, {
            "SUPERAV_BANCO": str(self.banco),
            "SUPERAV_QUARENTENA": str(self.tmp / "quarentena"),
        })
        self.ambiente.start()
        self.app = criar_app()
        self.app.testing = True
        self.cliente = self.app.test_client()

    def tearDown(self):
        self.ambiente.stop()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def gravar_historico(self):
        """Cria um histórico com 3 arquivos, um deles com <script> no nome."""
        motores = carregar_motores(["hash", "yara"])
        hash_, yara = motores
        h = historico.Historico(self.tmp, "manual", motores)
        try:
            for caminho, veredito, detalhe in [
                ("C:/teste/limpo.txt", Veredito.LIMPO, ""),
                ("C:/teste/virus.txt", Veredito.MALICIOSO, "Teste.SuperAV.FalsoVirus"),
                (NOME_COM_SCRIPT, Veredito.SUSPEITO, "regra <b>X</b>"),
            ]:
                h.gravar(RelatorioArquivo(Path(caminho), [
                    (hash_, Resultado(veredito, detalhe)),
                    (yara, Resultado(Veredito.LIMPO)),
                ]))
            h.finalizar()
        finally:
            h.fechar()
        return h.id

    def pegar(self, url, **kw):
        return self.cliente.get(url, base_url="http://127.0.0.1:8765", **kw)

    def token(self):
        """O token CSRF da sessão. Lido da SESSÃO e não do HTML: com a quarentena
        vazia a página não tem formulário, e o token não aparece no HTML (foi
        assim que um teste falhou pelo motivo errado durante a aula)."""
        self.pegar("/quarentena")  # qualquer página gera o token na sessão
        with self.cliente.session_transaction(base_url="http://127.0.0.1:8765") as sessao:
            return sessao["csrf"]


class TestePaginas(BasePainel):
    def test_sem_historico(self):
        resposta = self.pegar("/")
        self.assertEqual(resposta.status_code, 200)
        self.assertIn("Ainda não há histórico", resposta.get_data(as_text=True))

    def test_inicio_com_historico(self):
        self.gravar_historico()
        html = self.pegar("/").get_data(as_text=True)
        self.assertIn("Últimos escaneamentos", html)
        self.assertIn("Placar dos motores", html)
        self.assertRegex(html, r'class="numero">3</div><div class="rotulo">arquivos analisados')

    def test_pagina_do_escaneamento(self):
        numero = self.gravar_historico()
        html = self.pegar(f"/escaneamento/{numero}").get_data(as_text=True)
        self.assertIn("virus.txt", html)
        self.assertIn("Teste.SuperAV.FalsoVirus", html)

    def test_escaneamento_inexistente(self):
        self.gravar_historico()
        self.assertEqual(self.pegar("/escaneamento/999").status_code, 404)

    def test_motores(self):
        html = self.pegar("/motores").get_data(as_text=True)
        for codigo in ["hash", "tipo", "entropia", "pe", "yara", "fuzzy", "scripts", "reputacao"]:
            self.assertIn(f"<code>{codigo}</code>", html)

    def test_quarentena_vazia(self):
        self.assertIn("Vazia", self.pegar("/quarentena").get_data(as_text=True))


class TesteDefesas(BasePainel):
    def test_xss_nome_de_arquivo_e_escapado(self):
        numero = self.gravar_historico()
        html = self.pegar(f"/escaneamento/{numero}").get_data(as_text=True)
        self.assertNotIn("<script>alert", html)                    # não virou código
        self.assertIn("&lt;script&gt;alert(&#39;xss&#39;)", html)  # virou texto
        self.assertNotIn("<b>X</b>", html)

    def test_host_estranho_e_recusado(self):
        # DNS rebinding: o navegador chega com o Host do site do atacante
        resposta = self.cliente.get("/", base_url="http://site-do-atacante.com")
        self.assertEqual(resposta.status_code, 403)
        self.assertEqual(self.cliente.get("/", base_url="http://localhost:8765").status_code, 200)

    def test_token_aparece_no_formulario(self):
        arquivo = self.tmp / "x.txt"
        arquivo.write_bytes(b"x")
        quarentena.isolar(arquivo)
        pagina = self.pegar("/quarentena").get_data(as_text=True)
        achado = re.search(r'name="csrf" value="([^"]+)"', pagina)
        self.assertEqual(achado.group(1), self.token())

    def test_post_sem_token_e_recusado(self):
        resposta = self.cliente.post("/quarentena/abcdef12/restaurar", base_url="http://127.0.0.1:8765")
        self.assertEqual(resposta.status_code, 400)

    def test_post_com_token_errado_e_recusado(self):
        self.token()  # a sessão ganha um token...
        resposta = self.cliente.post("/quarentena/abcdef12/restaurar", data={"csrf": "chute"},
                                     base_url="http://127.0.0.1:8765")
        self.assertEqual(resposta.status_code, 400)  # ...mas o enviado é outro

    def test_restaurar_pelo_painel(self):
        arquivo = self.tmp / "isolado.txt"
        arquivo.write_bytes(b"conteudo de teste")
        item = quarentena.isolar(arquivo)
        resposta = self.cliente.post(f"/quarentena/{item.id}/restaurar", data={"csrf": self.token()},
                                     base_url="http://127.0.0.1:8765", follow_redirects=True)
        self.assertEqual(resposta.status_code, 200)
        self.assertIn("restaurado", resposta.get_data(as_text=True))
        self.assertEqual(arquivo.read_bytes(), b"conteudo de teste")

    def test_id_com_path_traversal(self):
        token = self.token()
        for item_id in ["..%2F..%2Fsegredo", "ABCDEF12", "abc", "abcdef123"]:
            resposta = self.cliente.post(f"/quarentena/{item_id}/restaurar", data={"csrf": token},
                                         base_url="http://127.0.0.1:8765")
            self.assertEqual(resposta.status_code, 404, item_id)

    def test_nucleo_tambem_recusa_id_estranho(self):
        for item_id in ["../../segredo", "..\\x", "", "abcdef1/"]:
            with self.assertRaises(quarentena.ErroQuarentena):
                quarentena.buscar(item_id)

    def test_cabecalhos_de_seguranca(self):
        cab = self.pegar("/").headers
        self.assertIn("script-src 'none'", cab["Content-Security-Policy"])
        self.assertEqual(cab["X-Frame-Options"], "DENY")
        self.assertEqual(cab["X-Content-Type-Options"], "nosniff")

    def test_painel_nao_consegue_escrever_no_banco(self):
        self.gravar_historico()
        with self.assertRaises(sqlite3.OperationalError):
            painel.ler("DELETE FROM analises")
        self.assertEqual(painel.ler("SELECT COUNT(*) AS n FROM analises")[0]["n"], 3)

    def test_rodar_usa_so_127_e_sem_debug(self):
        with mock.patch.object(painel.Flask, "run") as rodar_flask:
            painel.rodar(9999)
        rodar_flask.assert_called_once_with(host="127.0.0.1", port=9999, debug=False)


if __name__ == "__main__":
    unittest.main()
