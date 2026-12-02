"""Testes das conexões de rede (Aula 10).

A análise é testada com conexões DESCRITAS À MÃO (dados puros), sem depender de
quem está conectado na máquina. Os IPs "maliciosos" são das faixas reservadas
para documentação (RFC 5737 / RFC 3849), que não existem na internet de verdade.
Só um teste usa a rede real, e mesmo assim dentro da própria máquina (127.0.0.1).

Rodar: python -m unittest discover tests
"""

import os
import socket
import tempfile
import unittest
from pathlib import Path

from superav.core import rede
from superav.core.motor import Veredito
from superav.core.pontuacao import classificar

EXE_NORMAL = r"C:\Program Files\Navegador\navegador.exe"
EXE_DOWNLOADS = r"C:\Users\aluno\Downloads\fatura.exe"


def conexao(remoto_ip="8.8.8.8", remoto_porta=443, estado="ESTABLISHED", exe=EXE_NORMAL,
            local_ip="192.168.0.10", local_porta=50000, processo="app.exe", pid=1234):
    return rede.Conexao(pid, processo, exe, "TCP", local_ip, local_porta, remoto_ip, remoto_porta, estado)


class TesteTipoDeIp(unittest.TestCase):
    def test_classificacao(self):
        casos = {
            "127.0.0.1": "loopback", "::1": "loopback",
            "0.0.0.0": "todas", "::": "todas",
            "192.168.0.10": "privado", "10.0.0.5": "privado", "172.16.4.2": "privado",
            "169.254.10.1": "link-local", "fe80::1": "link-local",
            "224.0.0.251": "multicast",
            "8.8.8.8": "público", "1.1.1.1": "público",
            "": "nenhum",
        }
        for ip, esperado in casos.items():
            self.assertEqual(rede.tipo_de_ip(ip), esperado, ip)

    def test_ipv6_com_indice_de_interface(self):
        # O Windows mostra "fe80::1%12": o %12 diz por qual placa de rede sai
        self.assertEqual(rede.tipo_de_ip("fe80::1%12"), "link-local")

    def test_faixas_de_documentacao_nao_sao_publicas(self):
        # Pegadinha da aula: o Python considera essas faixas "privadas" (não roteáveis)
        for ip in ["192.0.2.1", "198.51.100.7", "203.0.113.66", "2001:db8::1"]:
            self.assertNotEqual(rede.tipo_de_ip(ip), "público", ip)


class TesteListaNegra(unittest.TestCase):
    def setUp(self):
        self.lista = rede.carregar_lista()

    def test_lista_do_projeto(self):
        self.assertGreaterEqual(len(self.lista), 4)

    def test_ip_exato_rede_cidr_e_ipv6(self):
        self.assertIn("ServidorDeComando", rede.na_lista("203.0.113.66", self.lista))
        self.assertIn("RedeExemplo1", rede.na_lista("192.0.2.200", self.lista))  # dentro do /24
        self.assertIn("RedeIPv6", rede.na_lista("2001:db8:bad::99", self.lista))
        self.assertIsNone(rede.na_lista("203.0.113.67", self.lista))  # vizinho, fora da lista
        self.assertIsNone(rede.na_lista("8.8.8.8", self.lista))
        self.assertIsNone(rede.na_lista("", self.lista))

    def test_linhas_invalidas_sao_ignoradas(self):
        arquivo = Path(tempfile.mkdtemp()) / "lista.ips"
        arquivo.write_text("# comentario\n\nnao-e-ip X\n10.9.9.0/24  Rede.Boa\n300.1.1.1 Y\n", encoding="utf-8")
        lista = rede.carregar_lista(arquivo)
        self.assertEqual(len(lista), 1)
        self.assertEqual(lista[0][1], "Rede.Boa")


class TesteAvaliarProcesso(unittest.TestCase):
    def setUp(self):
        self.lista = rede.carregar_lista()

    def avaliar(self, *conexoes):
        return rede.avaliar_processo(list(conexoes), self.lista)

    def test_navegador_comum_passa(self):
        p = self.avaliar(conexao(), conexao(remoto_ip="1.1.1.1"), conexao(estado="TIME_WAIT"))
        self.assertEqual(p.pontos, 0)
        self.assertEqual(p.resumo["externas"], 3)

    def test_ip_da_lista_negra_e_malicioso(self):
        p = self.avaliar(conexao(remoto_ip="203.0.113.66"))
        self.assertEqual(classificar(p).veredito, Veredito.MALICIOSO)

    def test_porta_incomum_sozinha_e_indicio_fraco(self):
        p = self.avaliar(conexao(remoto_porta=4444))
        self.assertEqual(p.pontos, 2)
        self.assertEqual(classificar(p).veredito, Veredito.LIMPO)

    def test_programa_de_downloads_falando_com_a_internet(self):
        p = self.avaliar(conexao(exe=EXE_DOWNLOADS))
        self.assertEqual(p.pontos, 3)
        self.assertEqual(classificar(p).veredito, Veredito.SUSPEITO)

    def test_programa_de_downloads_so_na_rede_local_nao_pontua(self):
        self.assertEqual(self.avaliar(conexao(exe=EXE_DOWNLOADS, remoto_ip="192.168.0.1")).pontos, 0)

    def test_soma_de_indicios_vira_malicioso(self):
        p = self.avaliar(conexao(exe=EXE_DOWNLOADS, remoto_porta=4444),
                         conexao(exe=EXE_DOWNLOADS, remoto_ip="1.1.1.1", remoto_porta=4444))
        self.assertEqual(p.pontos, 5)  # 3 (pasta) + 2 (porta), a porta contada UMA vez
        p2 = self.avaliar(conexao(exe=EXE_DOWNLOADS, remoto_porta=4444),
                          conexao(exe=EXE_DOWNLOADS, local_ip="0.0.0.0", local_porta=31337,
                                  remoto_ip="", remoto_porta=0, estado="LISTEN"))
        self.assertEqual(classificar(p2).veredito, Veredito.MALICIOSO)

    def test_mesmo_indicio_em_muitas_conexoes_conta_uma_vez(self):
        p = self.avaliar(*[conexao(remoto_ip="203.0.113.66", local_porta=50000 + i) for i in range(30)])
        self.assertEqual(p.pontos, 6)

    def test_escutar_em_porta_de_backdoor(self):
        p = self.avaliar(conexao(local_ip="0.0.0.0", local_porta=31337, remoto_ip="",
                                 remoto_porta=0, estado="LISTEN"))
        self.assertEqual(p.pontos, 3)


class TesteAgrupar(unittest.TestCase):
    def test_agrupa_por_pid_e_nome(self):
        grupos = rede.agrupar_por_processo([
            conexao(pid=1, processo="a.exe"), conexao(pid=1, processo="a.exe"),
            conexao(pid=2, processo="b.exe"),
        ])
        self.assertEqual({k: len(v) for k, v in grupos.items()}, {(1, "a.exe"): 2, (2, "b.exe"): 1})


@unittest.skipUnless(rede.psutil, "precisa do psutil")
class TesteColetarDeVerdade(unittest.TestCase):
    def test_enxerga_uma_conexao_que_nos_mesmos_abrimos(self):
        servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        servidor.bind(("127.0.0.1", 0))  # porta 0 = o sistema escolhe uma livre
        servidor.listen(1)
        porta = servidor.getsockname()[1]
        cliente = socket.create_connection(("127.0.0.1", porta))
        aceito, _ = servidor.accept()
        try:
            nossas = [c for c in rede.coletar() if c.pid == os.getpid()]
            escutando = [c for c in nossas if c.estado == "LISTEN" and c.local_porta == porta]
            ligadas = [c for c in nossas if c.estado == "ESTABLISHED" and c.remoto_porta == porta]
            self.assertEqual(len(escutando), 1)
            self.assertEqual(len(ligadas), 1)
            self.assertEqual(ligadas[0].protocolo, "TCP")
            self.assertEqual(rede.tipo_de_ip(ligadas[0].remoto_ip), "loopback")
        finally:
            for s in (aceito, cliente, servidor):
                s.close()


if __name__ == "__main__":
    unittest.main()
