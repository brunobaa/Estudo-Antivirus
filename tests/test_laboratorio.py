"""Testes do verificador de laboratório (Aula 13).

As máquinas são DESCRITAS À MÃO (Maquina(...)): dá para testar uma VM bem isolada,
uma VM com internet e um PC físico, sem precisar ter nenhuma delas.
Só um teste roda a coleta de verdade, e só confere que ela não quebra.

Rodar: python -m unittest discover tests
"""

import unittest

from superav.core import laboratorio as lab
from superav.core.laboratorio import MANUAL, OK, PERIGO, Maquina


def estados(maquina):
    return {i.titulo: i.estado for i in lab.avaliar(maquina)}


class TesteHipervisor(unittest.TestCase):
    def test_reconhece_os_hipervisores_comuns(self):
        casos = [
            ("innotek GmbH", "VirtualBox", "VirtualBox"),
            ("VMware, Inc.", "VMware Virtual Platform", "VMware"),
            ("Microsoft Corporation", "Virtual Machine", "Hyper-V"),
            ("QEMU", "Standard PC (Q35 + ICH9, 2009)", "QEMU/KVM"),
            ("Xen", "HVM domU", "Xen"),
        ]
        for fabricante, modelo, esperado in casos:
            self.assertEqual(lab.hipervisor(fabricante, modelo), esperado, fabricante)

    def test_computadores_fisicos(self):
        for fabricante, modelo in [("Dell Inc.", "Inspiron 14 7445 2-in-1"), ("LENOVO", "20XW"),
                                   ("Microsoft Corporation", "Surface Laptop 5"), ("", "")]:
            self.assertIsNone(lab.hipervisor(fabricante, modelo), modelo)


class TesteAvaliar(unittest.TestCase):
    VM_ISOLADA = Maquina("innotek GmbH", "VirtualBox", interfaces_ativas=[], rota_internet=False)

    def test_vm_bem_isolada_esta_pronta(self):
        itens = lab.avaliar(self.VM_ISOLADA)
        self.assertTrue(lab.pronto(itens))
        automaticos = [i for i in itens if i.estado != MANUAL]
        self.assertTrue(all(i.estado == OK for i in automaticos))

    def test_pc_fisico_nunca_e_laboratorio(self):
        pc = Maquina("Dell Inc.", "Inspiron", interfaces_ativas=[], rota_internet=False)
        self.assertEqual(estados(pc)["Máquina virtual"], PERIGO)
        self.assertFalse(lab.pronto(lab.avaliar(pc)))

    def test_vm_com_internet_nao_esta_pronta(self):
        vm = Maquina("VMware, Inc.", "VMware7,1", interfaces_ativas=["Ethernet0"], rota_internet=True)
        e = estados(vm)
        self.assertEqual(e["Sem internet"], PERIGO)
        self.assertEqual(e["Rede isolada"], PERIGO)
        self.assertFalse(lab.pronto(lab.avaliar(vm)))

    def test_rede_so_do_laboratorio_e_um_alerta_nao_um_bloqueio(self):
        # host-only: a VM conversa com outra VM de análise, mas não com a internet
        vm = Maquina("innotek GmbH", "VirtualBox", interfaces_ativas=["Ethernet"], rota_internet=False)
        self.assertEqual(estados(vm)["Rede isolada"], "⚠️")
        self.assertTrue(lab.pronto(lab.avaliar(vm)))

    def test_pasta_compartilhada_bloqueia(self):
        vm = Maquina("innotek GmbH", "VirtualBox", discos_de_rede=[r"\\VBOXSVR\compartilhada"])
        self.assertEqual(estados(vm)["Sem pastas compartilhadas"], PERIGO)
        self.assertFalse(lab.pronto(lab.avaliar(vm)))

    def test_itens_manuais_sempre_aparecem(self):
        manuais = [i.titulo for i in lab.avaliar(self.VM_ISOLADA) if i.estado == MANUAL]
        self.assertEqual(manuais, ["Snapshot limpo", "Área de transferência e arrastar-e-soltar",
                                   "Fora do OneDrive/Git"])


class TesteColetaDeVerdade(unittest.TestCase):
    def test_coleta_nao_quebra_e_e_so_leitura(self):
        maquina = lab.coletar()
        self.assertIsInstance(maquina, Maquina)
        self.assertIsInstance(maquina.rota_internet, bool)
        self.assertIsInstance(maquina.interfaces_ativas, list)


if __name__ == "__main__":
    unittest.main()
