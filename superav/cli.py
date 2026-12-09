"""Linha de comando do Super Antivírus.

    python -m superav escanear <arquivo-ou-pasta> [--motores hash,yara] [--so-ameacas] [--quarentena] [--sem-historico]
    python -m superav quarentena listar | isolar <arquivo> | restaurar <id> | apagar <id> --sim
    python -m superav vigiar <pasta> [--quarentena] [--duracao 60] [--sem-historico]
    python -m superav rede [--todas] [--escanear-exes]
    python -m superav reputacao <arquivo>
    python -m superav painel [--porta 8765]
    python -m superav laboratorio
    python -m superav historico [ultimos | ver <n> | motores | reincidentes]
    python -m superav sql "SELECT ..."
    python -m superav motores
    python -m superav hash <arquivo>
    python -m superav cabecalho <arquivo> [--bytes 64]
    python -m superav entropia <arquivo> [--linhas 16]
    python -m superav pe <arquivo>
    python -m superav yara <arquivo>
    python -m superav fuzzy <arquivo> [<outro-arquivo>]
    python -m superav script <arquivo>
    python -m superav adicionar-assinatura <arquivo> --nome Nome.Da.Ameaca

Código de saída (igual aos antivírus de verdade, útil em scripts):
    0 = nada encontrado   1 = algo suspeito   2 = ameaça encontrada
"""

from __future__ import annotations

import argparse
import math
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

from superav import __version__
from superav.core import historico, quarentena
from superav.core.reputacao import ErroReputacao
from superav.core.motor import Arquivo, Veredito
from superav.core.registro import carregar_motores
from superav.core.relatorio import imprimir_arquivo, imprimir_resumo
from superav.core.scanner import escanear
from superav.motores.hash import PASTA_ASSINATURAS, carregar_base
from superav.motores.entropia import ALTA, TAMANHO_BLOCO, medir
from superav.motores.tipo import extensoes, identificar


class _Gravador:
    """Grava no histórico sem nunca atrapalhar o antivírus: se o banco falhar,
    avisa uma vez e o escaneamento continua normalmente."""

    FALHAS = (sqlite3.Error, OSError, historico.ErroHistorico)

    def __init__(self, ligado: bool, alvo: Path, origem: str, motores):
        self.historico = None
        # Alvo que não existe vai dar erro logo adiante: não vira uma linha no banco
        if ligado and Path(alvo).exists():
            self._tentar(lambda: setattr(self, "historico", historico.Historico(alvo, origem, motores)))

    def _tentar(self, acao) -> None:
        try:
            acao()
        except self.FALHAS as erro:
            print(f"⚠️  histórico desligado: {erro}", file=sys.stderr)
            self.fechar()

    def gravar(self, relatorio) -> None:
        if self.historico:
            self._tentar(lambda: self.historico.gravar(relatorio))

    def finalizar(self) -> None:
        if self.historico:
            self._tentar(self.historico.finalizar)

    def fechar(self) -> None:
        if self.historico:
            self.historico.fechar()
            self.historico = None


def _isolar_do_scan(relatorio):
    """Manda para a quarentena um arquivo que o scan julgou malicioso."""
    motivos = [f"{m.id}: {r.detalhe}" for m, r in relatorio.resultados if r.veredito == Veredito.MALICIOSO]
    try:
        item = quarentena.isolar(relatorio.caminho, motivo="; ".join(motivos))
    except (quarentena.ErroQuarentena, OSError) as erro:
        print(f"   ⚠️  não consegui isolar: {erro}")
        return None
    print(f"   🔒 isolado na quarentena (id {item.id})")
    return item


def _cmd_quarentena(args: argparse.Namespace) -> int:
    acao = args.acao
    if acao == "listar":
        itens = quarentena.listar()
        print(f"🔒 Quarentena em {quarentena.pasta_quarentena()}\n")
        if not itens:
            print("  vazia ✅")
        for item in itens:
            print(f"  [{item.id}]  {item.data}  {item.tamanho:,} bytes")
            print(f"      de:     {item.caminho_original}")
            print(f"      motivo: {item.motivo}")
        return 0

    if acao == "isolar":
        item = quarentena.isolar(Path(args.alvo), motivo=args.motivo)
        print(f"🔒 {item.caminho_original}\n   isolado com id {item.id} (sha256 {item.sha256[:16]}…)")
        return 0

    if acao == "restaurar":
        destino = quarentena.restaurar(args.alvo, Path(args.destino) if args.destino else None, args.forcar)
        print(f"↩️  restaurado em {destino}")
        return 0

    # apagar
    item = quarentena.buscar(args.alvo)
    if not args.sim:
        print(f"⚠️  isto apaga DE VEZ o item {item.id} ({item.caminho_original}).\n"
              f"   Não tem como desfazer. Para confirmar, repita com --sim")
        return 1
    quarentena.apagar(args.alvo)
    print(f"🗑️  item {item.id} apagado definitivamente")
    return 0


def _cmd_vigiar(args: argparse.Namespace) -> int:
    """Proteção em tempo real: analisa cada arquivo novo da pasta."""
    from datetime import datetime

    from superav.core.relatorio import FINAL
    from superav.core.tempo_real import Vigia, vigiar

    ids = [i.strip() for i in args.motores.split(",")] if args.motores else None
    motores = carregar_motores(ids)

    if not Path(args.pasta).is_dir():
        raise FileNotFoundError(f"não é uma pasta: {args.pasta}")
    gravador = _Gravador(not args.sem_historico, Path(args.pasta), "tempo_real", motores)

    def ao_analisar(relatorio, item):
        gravador.gravar(relatorio)
        hora = datetime.now().strftime("%H:%M:%S")
        if args.detalhes:
            imprimir_arquivo(relatorio)
        else:
            print(f"[{hora}] {FINAL[relatorio.veredito_final]:<18} {relatorio.caminho}")
            for motor, resultado in relatorio.resultados:
                if resultado.veredito >= Veredito.SUSPEITO:
                    print(f"           └─ {motor.nome}: {resultado.detalhe}")
        if item:
            print(f"           🔒 isolado na quarentena (id {item.id})")
        sys.stdout.flush()

    vigia = Vigia(motores, ao_analisar, usar_quarentena=args.quarentena, espera=args.espera,
                  pastas_ignoradas=historico.arquivos_do_banco())
    modo = "🔒 com quarentena automática" if args.quarentena else "só avisando"
    print(f"👁️  Vigiando {Path(args.pasta).resolve()} ({modo})")
    print("   Arquivos novos ou alterados serão analisados. Ctrl+C para parar.\n")
    sys.stdout.flush()
    try:
        vigiar(Path(args.pasta), vigia, duracao=args.duracao)
    except KeyboardInterrupt:
        pass  # Ctrl+C é o jeito normal de encerrar o vigia
    except BaseException:
        gravador.fechar()
        raise
    gravador.finalizar()
    gravador.fechar()
    print("\n👁️  Vigia encerrado.")
    return 0


def _cmd_rede(args: argparse.Namespace) -> int:
    """Lista as conexões de rede por processo e aponta as suspeitas (Aula 10)."""
    from superav.core import rede
    from superav.core.pontuacao import classificar
    from superav.core.relatorio import FINAL
    from superav.core.scanner import escanear_arquivo

    conexoes = rede.coletar()
    lista = rede.carregar_lista()
    grupos = rede.agrupar_por_processo(conexoes)
    motores = carregar_motores() if args.escanear_exes else []
    exes_analisados: dict[str, Veredito] = {}

    avaliados = []
    for (pid, nome), lista_con in grupos.items():
        pontuacao = rede.avaliar_processo(lista_con, lista)
        exe = lista_con[0].exe
        # Opcional: passa o executável do processo pelos 7 motores do Módulo 1
        if motores and exe and pontuacao.resumo["externas"] and Path(exe).is_file():
            if exe not in exes_analisados:
                exes_analisados[exe] = escanear_arquivo(Path(exe), motores).veredito_final
            if exes_analisados[exe] == Veredito.MALICIOSO:
                pontuacao.marcar(6, "o executável deste processo foi acusado pelos motores de arquivo")
            elif exes_analisados[exe] == Veredito.SUSPEITO:
                pontuacao.marcar(2, "o executável deste processo é suspeito para os motores de arquivo")
        avaliados.append((pid, nome, exe, lista_con, pontuacao, classificar(pontuacao).veredito))

    externas = sum(1 for c in conexoes if rede.tipo_de_ip(c.remoto_ip) == "público")
    print(f"🌐 {len(conexoes)} sockets de {len(grupos)} processos ({externas} conexões com IP público)")
    print(f"   lista negra: {len(lista)} redes"
          + (f" · executáveis analisados: {len(exes_analisados)}" if motores else "") + "\n")

    avaliados.sort(key=lambda a: (-a[5], -a[4].pontos, a[1].lower()))
    mostrados = 0
    for pid, nome, exe, lista_con, pontuacao, veredito in avaliados:
        if veredito < Veredito.SUSPEITO and not args.todas:
            continue
        mostrados += 1
        print(f"  {FINAL[veredito]:<18} {nome} (PID {pid})  {exe}")
        for sinal in pontuacao.sinais:
            print(f"     └─ +{sinal.pontos} {sinal.texto}")
        for c in lista_con[: args.limite]:
            remoto = f"{c.remoto_ip}:{c.remoto_porta}" if c.remoto_ip else "-"
            print(f"     {c.protocolo} {c.local_ip}:{c.local_porta} → {remoto} "
                  f"[{rede.tipo_de_ip(c.remoto_ip or c.local_ip)}] {c.estado}")
        if len(lista_con) > args.limite:
            print(f"     ... e mais {len(lista_con) - args.limite} conexões")
        print()

    if not mostrados:
        print("  ✅ nenhum processo com conexões suspeitas (use --todas para ver tudo)")
    pior = max((a[5] for a in avaliados), default=Veredito.LIMPO)
    return 2 if pior == Veredito.MALICIOSO else 1 if pior == Veredito.SUSPEITO else 0


def _cmd_reputacao(args: argparse.Namespace) -> int:
    """Consulta o hash de um arquivo no VirusTotal (Aula 11). Só o hash sai da máquina."""
    from superav.core import reputacao as rep
    from superav.core.relatorio import ROTULOS
    from superav.motores.reputacao import classificar

    arquivo = _abrir_arquivo(args.arquivo)
    sha = arquivo.hash()
    print(f"📄 {arquivo.caminho}  ({arquivo.tamanho:,} bytes)")
    print(f"   sha256  {sha}\n")

    chave = rep.chave_api()
    if not chave:
        print("  ⏳ sem chave do VirusTotal. Para configurar (uma vez só):")
        print("     1. crie uma conta grátis em virustotal.com e copie a API key do seu perfil")
        print(f"     2. salve a chave sozinha num arquivo: {rep.pasta_superav() / 'virustotal.chave'}")
        print("        (ou defina a variável de ambiente SUPERAV_VT_CHAVE)")
        return 3

    cliente = rep.ClienteVT(chave)
    do_cache = cliente.do_cache(sha) is not None
    reputacao = cliente.consultar(sha)
    origem = "cache local" if do_cache else "VirusTotal (consulta nova)"
    resultado = classificar(reputacao)

    print(f"  fonte: {origem}")
    if reputacao.encontrado:
        fracao = reputacao.maliciosos / reputacao.total if reputacao.total else 0
        print(f"  acusam: {_barra(fracao * 8)} {reputacao.maliciosos}/{reputacao.total}")
        if reputacao.suspeitos:
            print(f"  suspeitos: {reputacao.suspeitos}")
        if reputacao.rotulo:
            print(f"  ameaça: {reputacao.rotulo}")
        if reputacao.nome:
            print(f"  nome mais comum lá: {reputacao.nome}")
        print(f"  página: https://www.virustotal.com/gui/file/{sha}")
    print(f"\n  Veredito: {ROTULOS[resultado.veredito]}  {resultado.detalhe}")
    return 2 if resultado.veredito == Veredito.MALICIOSO else 1 if resultado.veredito == Veredito.SUSPEITO else 0


def _cmd_laboratorio(args: argparse.Namespace) -> int:
    """Checklist: este ambiente é um laboratório isolado? (Aula 13). Só lê, não muda nada."""
    from superav.core import laboratorio as lab

    print("🧪 Verificando se este ambiente é um laboratório isolado...\n")
    itens = lab.avaliar(lab.coletar())
    for item in itens:
        print(f"  {item.estado}  {item.titulo:<42} {item.detalhe}")
    print()
    if lab.pronto(itens):
        print("  ✅ Nenhum problema automático. Confira os itens 📝 antes de trazer uma amostra.")
        return 0
    print("  ❌ Este ambiente NÃO é um laboratório isolado. Não analise amostras reais aqui.")
    return 1


def _cmd_painel(args: argparse.Namespace) -> int:
    """Abre o painel web em http://127.0.0.1:<porta> (Aula 12)."""
    from superav import painel

    print(f"🖥️  Painel em http://127.0.0.1:{args.porta}  (só nesta máquina; Ctrl+C para parar)\n")
    sys.stdout.flush()
    try:
        painel.rodar(args.porta)
    except KeyboardInterrupt:
        pass
    return 0


def _cmd_escanear(args: argparse.Namespace) -> int:
    ids = [i.strip() for i in args.motores.split(",")] if args.motores else None
    motores = carregar_motores(ids)

    relatorios = []
    isolados = []
    gravador = _Gravador(not args.sem_historico, Path(args.alvo), "manual", motores)
    try:
        for relatorio in escanear(Path(args.alvo), motores, com_hash=not args.sem_historico):
            relatorios.append(relatorio)
            gravador.gravar(relatorio)
            if not args.so_ameacas or relatorio.veredito_final >= Veredito.SUSPEITO:
                imprimir_arquivo(relatorio)
            # Só age sozinho quando a certeza é alta (🚨). Suspeitos ficam para o usuário decidir.
            if args.quarentena and relatorio.veredito_final == Veredito.MALICIOSO:
                isolados.append(_isolar_do_scan(relatorio))
        gravador.finalizar()  # com Ctrl+C não chega aqui: o escaneamento fica "incompleto"
    finally:
        gravador.fechar()
    imprimir_resumo(relatorios)
    if args.quarentena:
        ok = [i for i in isolados if i]
        print(f"  🔒 Enviados para a quarentena: {len(ok)}"
              + ("  (veja com: python -m superav quarentena listar)" if ok else ""))

    pior = max((r.veredito_final for r in relatorios), default=Veredito.LIMPO)
    if pior == Veredito.MALICIOSO:
        return 2
    if pior == Veredito.SUSPEITO:
        return 1
    return 0


def _imprimir_tabela(cursor, limite: int | None = None) -> None:
    if cursor.description is None:  # comando que não devolve linhas
        return
    cabecalho = [coluna[0] for coluna in cursor.description]
    linhas = cursor.fetchall() if limite is None else cursor.fetchmany(limite + 1)
    cortou = limite is not None and len(linhas) > limite
    if cortou:
        linhas = linhas[:limite]

    def celula(valor) -> str:
        texto = "NULL" if valor is None else " ".join(str(valor).split())
        # Corta no MEIO: num caminho, o fim (nome do arquivo) é o que mais interessa
        return texto if len(texto) <= 70 else texto[:24] + "…" + texto[-45:]

    tabela = [[celula(v) for v in linha] for linha in linhas]
    larguras = [max(len(linha[i]) for linha in [cabecalho, *tabela]) for i in range(len(cabecalho))]
    for linha in [cabecalho, ["─" * n for n in larguras], *tabela]:
        print("  " + "  ".join(v.ljust(n) for v, n in zip(linha, larguras)).rstrip())
    sobra = f" (mostrando só {limite}; use --limite para ver mais)" if cortou else ""
    print(f"\n  {len(tabela)} linha(s){sobra}")


def _cmd_historico(args: argparse.Namespace) -> int:
    if args.visao == "ver" and args.numero is None:
        raise ValueError("diga qual escaneamento: python -m superav historico ver <n>")
    parametros = {"limite": args.limite, "escaneamento": args.numero}
    with closing(historico.conectar_leitura()) as con:
        print(f"🗄️  Histórico em {historico.caminho_banco()}\n")
        if args.visao == "ver" and not con.execute(
                "SELECT 1 FROM escaneamentos WHERE id = ?", (args.numero,)).fetchone():
            raise ValueError(f"não existe o escaneamento {args.numero}")
        _imprimir_tabela(con.execute(historico.consulta(args.visao), parametros))
    return 0


def _cmd_sql(args: argparse.Namespace) -> int:
    """Roda uma consulta sua no histórico. O banco é aberto só para leitura."""
    with closing(historico.conectar_leitura()) as con:
        _imprimir_tabela(con.execute(args.consulta), args.limite)
    return 0


def _cmd_motores(_args: argparse.Namespace) -> int:
    print("Motores do Super Antivírus:\n")
    for motor in carregar_motores():
        status = "✅ pronto  " if motor.pronto else "⏳ pendente"
        print(f"  Aula {motor.aula:>2}  {status}  {motor.id:<10} {motor.nome}")
    return 0


def _abrir_arquivo(caminho: str) -> Arquivo:
    if not Path(caminho).is_file():
        raise FileNotFoundError(f"não é um arquivo: {caminho}")
    return Arquivo(Path(caminho))


def _cmd_hash(args: argparse.Namespace) -> int:
    arquivo = _abrir_arquivo(args.arquivo)
    print(f"📄 {arquivo.caminho}  ({arquivo.tamanho} bytes)")
    for algoritmo in ("md5", "sha1", "sha256"):
        print(f"   {algoritmo:<7} {arquivo.hash(algoritmo)}")
    return 0


def _cmd_cabecalho(args: argparse.Namespace) -> int:
    """Mostra os primeiros bytes em hexadecimal, como um editor hex."""
    arquivo = _abrir_arquivo(args.arquivo)
    dados = arquivo.cabecalho(args.bytes)
    real = identificar(arquivo.cabecalho(64))
    ext, _ = extensoes(arquivo.caminho.name)

    print(f"📄 {arquivo.caminho}  ({arquivo.tamanho} bytes)\n")
    print("  posição  " + " ".join(f"{i:02X}" for i in range(16)) + "   texto")
    for inicio in range(0, len(dados), 16):
        linha = dados[inicio:inicio + 16]
        hexa = " ".join(f"{b:02X}" for b in linha).ljust(47)
        texto = "".join(chr(b) if 32 <= b < 127 else "." for b in linha)
        print(f"  {inicio:08X} {hexa}   {texto}")

    print(f"\n  extensão no nome: .{ext}" if ext else "\n  extensão no nome: (nenhuma)")
    if real:
        magic = " ".join(f"{b:02X}" for b in real.magic)
        onde = f" na posição {real.deslocamento}" if real.deslocamento else ""
        print(f"  tipo real:        {real.nome}  (magic bytes {magic}{onde})")
    else:
        print("  tipo real:        desconhecido (sem magic bytes da nossa tabela)")
    return 0


def _barra(valor: float, largura: int = 32) -> str:
    cheio = round(valor / 8 * largura)
    return "█" * cheio + "░" * (largura - cheio)


def _cmd_entropia(args: argparse.Namespace) -> int:
    """Desenha a entropia ao longo do arquivo, pedaço por pedaço."""
    arquivo = _abrir_arquivo(args.arquivo)
    medida = medir(arquivo.dados)
    print(f"📄 {arquivo.caminho}  ({arquivo.tamanho} bytes)\n")
    print(f"  entropia geral: {_barra(medida.geral)} {medida.geral:.2f} / 8 bits/byte\n")

    if not medida.blocos:
        return 0
    # Junta os blocos em no máximo `--linhas` faixas, para caber na tela
    por_linha = max(1, math.ceil(len(medida.blocos) / args.linhas))
    print("  posição        entropia por trecho          (0 ─── 4 ─── 7.2 ─ 8)")
    for i in range(0, len(medida.blocos), por_linha):
        grupo = medida.blocos[i:i + por_linha]
        valor = sum(grupo) / len(grupo)
        alerta = "  ◄ parece aleatório" if valor >= ALTA else ""
        print(f"  {i * TAMANHO_BLOCO:>10,}  {_barra(valor)} {valor:4.2f}{alerta}")
    print(f"\n  cada linha = {por_linha * TAMANHO_BLOCO // 1024} KB;"
          f" {medida.fracao_alta:.0%} dos trechos acima de {ALTA}")
    return 0


def _cmd_pe(args: argparse.Namespace) -> int:
    """Raio-X de um executável do Windows: seções, imports e veredito."""
    import superav.motores.pe as mpe
    from superav.core.relatorio import ROTULOS

    if mpe.pefile is None:
        print("erro: a biblioteca pefile não está instalada (pip install pefile)", file=sys.stderr)
        return 3

    arquivo = _abrir_arquivo(args.arquivo)
    print(f"📄 {arquivo.caminho}  ({arquivo.tamanho:,} bytes)\n")

    pe = mpe.pefile.PE(data=arquivo.dados, fast_load=True)
    pe.parse_data_directories(
        directories=[mpe.pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
    )
    print("  seção        tam.(bytes)  entropia  flags (X=exec W=grava R=lê)")
    for s in pe.sections:
        nome = s.Name.rstrip(b"\x00").decode("latin-1", "replace")
        f = s.Characteristics
        marcas = ("X" if f & 0x20000000 else "-") + ("W" if f & 0x80000000 else "-") + ("R" if f & 0x40000000 else "-")
        print(f"  {nome:<12} {s.SizeOfRawData:>10,}  {s.get_entropy():>7.2f}  {marcas}")

    dlls = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
    total = sum(len(d.imports) for d in dlls)
    print(f"\n  imports: {total} funções de {len(dlls)} DLLs")
    pe.close()

    resultado = mpe.MotorPE().analisar(arquivo)
    print(f"\n  Veredito: {ROTULOS[resultado.veredito]}  {resultado.detalhe}")
    return 0


def _cmd_yara(args: argparse.Namespace) -> int:
    """Mostra quais regras YARA casaram e ONDE no arquivo cada trecho apareceu."""
    import superav.motores.yara as myara
    from superav.core.relatorio import ROTULOS

    if myara.yara is None:
        print("erro: a biblioteca yara-python não está instalada (pip install yara-python)", file=sys.stderr)
        return 3

    arquivo = _abrir_arquivo(args.arquivo)
    regras, total = myara.compilar()
    print(f"📄 {arquivo.caminho}  ({arquivo.tamanho:,} bytes)   {total} regras carregadas\n")

    casadas = regras.match(data=arquivo.dados, timeout=10) if regras else []
    if not casadas:
        print("  nenhuma regra casou ✅")
        return 0

    for regra in casadas:
        veredito = myara.severidade(regra)
        print(f"  {ROTULOS[veredito]}  {regra.rule}")
        if "descricao" in regra.meta:
            print(f"      {regra.meta['descricao']}")
        for achado in regra.strings:
            for ocorrencia in achado.instances[:3]:
                trecho = ocorrencia.matched_data[:40].decode("latin-1").replace("\n", " ")
                print(f"      {achado.identifier:<8} posição {ocorrencia.offset:>6}  \"{trecho}\"")
        if not regra.strings:
            print("      (casou só pela condition, sem strings)")
        print()
    return 0


def _cmd_fuzzy(args: argparse.Namespace) -> int:
    """Mostra o hash ssdeep; com 2 arquivos, mede a semelhança entre eles."""
    import superav.motores.fuzzy as mfuzzy

    if mfuzzy.ppdeep is None:
        print("erro: a biblioteca ppdeep não está instalada (pip install ppdeep)", file=sys.stderr)
        return 3

    hashes = []
    for caminho in args.arquivos:
        arquivo = _abrir_arquivo(caminho)
        valor = mfuzzy.ppdeep.hash(arquivo.dados)
        hashes.append(valor)
        print(f"📄 {arquivo.caminho}  ({arquivo.tamanho:,} bytes)")
        print(f"   ssdeep  {valor}")
        print(f"   sha256  {arquivo.hash()}\n")

    if len(hashes) == 2:
        nota = mfuzzy.ppdeep.compare(*hashes)
        print(f"  semelhança: {_barra(nota / 100 * 8)} {nota}%")
    else:
        nota, familia = mfuzzy.mais_parecido(hashes[0], mfuzzy.carregar_base())
        alvo = f" ({familia})" if familia else ""
        print(f"  mais parecido na base: {_barra(nota / 100 * 8)} {nota}%{alvo}")
    return 0


def _cmd_script(args: argparse.Namespace) -> int:
    """Lista cada indício encontrado num script, com os pontos de cada um."""
    from superav.core.pontuacao import MALICIOSO_A_PARTIR, SUSPEITO_A_PARTIR
    from superav.core.relatorio import ROTULOS
    from superav.motores.scripts import MotorScripts, analisar_texto, decodificar, e_script

    arquivo = _abrir_arquivo(args.arquivo)
    print(f"📄 {arquivo.caminho}  ({arquivo.tamanho:,} bytes)\n")
    if not e_script(arquivo.caminho.name):
        print("  (a extensão não é de script, mas vou analisar o texto mesmo assim)\n")

    pontuacao = analisar_texto(decodificar(arquivo.dados))
    if not pontuacao.sinais:
        print("  nenhum indício encontrado")
    for sinal in pontuacao.sinais:
        print(f"  +{sinal.pontos}  {sinal.texto}")

    total = pontuacao.pontos
    print(f"\n  total: {total} pts   (🟡 a partir de {SUSPEITO_A_PARTIR}, 🚨 a partir de {MALICIOSO_A_PARTIR})")
    resultado = MotorScripts().analisar(arquivo)
    print(f"  Veredito do motor: {ROTULOS[resultado.veredito]}")
    return 0


def _cmd_adicionar_assinatura(args: argparse.Namespace) -> int:
    arquivo = _abrir_arquivo(args.arquivo)
    if args.fuzzy:
        return _adicionar_fuzzy(arquivo, args.nome)
    valor = arquivo.hash("sha256")
    destino = PASTA_ASSINATURAS / "minhas.txt"
    if valor in carregar_base().get("sha256", {}):
        print(f"já está na base: {valor}")
        return 0
    novo = not destino.exists()
    with open(destino, "a", encoding="utf-8") as f:
        if novo:
            f.write("# Assinaturas adicionadas com: python -m superav adicionar-assinatura\n")
        f.write(f"{valor}  {args.nome}\n")
    print(f"✅ assinatura adicionada em {destino.name}: {valor}  {args.nome}")
    return 0


def _adicionar_fuzzy(arquivo: Arquivo, nome: str) -> int:
    import superav.motores.fuzzy as mfuzzy

    if mfuzzy.ppdeep is None:
        print("erro: a biblioteca ppdeep não está instalada (pip install ppdeep)", file=sys.stderr)
        return 3
    if arquivo.tamanho < mfuzzy.TAMANHO_MINIMO:
        print(f"erro: arquivo pequeno demais para fuzzy (mínimo {mfuzzy.TAMANHO_MINIMO} bytes)",
              file=sys.stderr)
        return 3
    valor = mfuzzy.ppdeep.hash(arquivo.dados)
    destino = PASTA_ASSINATURAS / "minhas.ssdeep"
    novo = not destino.exists()
    with open(destino, "a", encoding="utf-8") as f:
        if novo:
            f.write("# Assinaturas fuzzy adicionadas com: adicionar-assinatura --fuzzy\n")
        f.write(f"{valor}  {nome}\n")
    print(f"✅ assinatura fuzzy adicionada em {destino.name}: {valor}  {nome}")
    return 0


def main(argv: list[str] | None = None) -> int:
    # Garante que os emojis apareçam certo no terminal do Windows
    for fluxo in (sys.stdout, sys.stderr):
        if hasattr(fluxo, "reconfigure"):
            fluxo.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(
        prog="superav", description="Super Antivírus: vários motores, um veredito."
    )
    parser.add_argument("--version", action="version", version=f"superav {__version__}")
    sub = parser.add_subparsers(dest="comando", required=True)

    p_scan = sub.add_parser("escanear", help="escaneia um arquivo ou uma pasta")
    p_scan.add_argument("alvo", help="arquivo ou pasta para escanear")
    p_scan.add_argument("--motores", help="só estes motores, separados por vírgula (ex: hash,yara)")
    p_scan.add_argument("--so-ameacas", action="store_true", help="mostra só os arquivos suspeitos/maliciosos")
    p_scan.add_argument("--quarentena", action="store_true",
                        help="manda para a quarentena os arquivos MALICIOSOS (🚨) encontrados")
    p_scan.add_argument("--sem-historico", action="store_true", help="não grava este escaneamento no banco")
    p_scan.set_defaults(func=_cmd_escanear)

    p_vig = sub.add_parser("vigiar", help="proteção em tempo real: analisa cada arquivo novo da pasta")
    p_vig.add_argument("pasta")
    p_vig.add_argument("--quarentena", action="store_true", help="isola sozinho os arquivos MALICIOSOS (🚨)")
    p_vig.add_argument("--motores", help="só estes motores, separados por vírgula")
    p_vig.add_argument("--espera", type=float, default=1.0,
                       help="segundos sem mudanças antes de analisar (padrão 1.0)")
    p_vig.add_argument("--duracao", type=float, help="para sozinho depois de N segundos")
    p_vig.add_argument("--detalhes", action="store_true", help="mostra o relatório completo de cada arquivo")
    p_vig.add_argument("--sem-historico", action="store_true", help="não grava as análises no banco")
    p_vig.set_defaults(func=_cmd_vigiar)

    p_rede = sub.add_parser("rede", help="conexões de rede por processo, apontando as suspeitas")
    p_rede.add_argument("--todas", action="store_true", help="mostra todos os processos, não só os suspeitos")
    p_rede.add_argument("--limite", type=int, default=5, help="conexões mostradas por processo (padrão 5)")
    p_rede.add_argument("--escanear-exes", action="store_true",
                        help="passa o executável de cada processo com conexão externa pelos motores")
    p_rede.set_defaults(func=_cmd_rede)

    p_lab = sub.add_parser("laboratorio", help="confere se este ambiente é um laboratório isolado")
    p_lab.set_defaults(func=_cmd_laboratorio)

    p_pai = sub.add_parser("painel", help="abre o painel web (histórico e quarentena) no navegador")
    p_pai.add_argument("--porta", type=int, default=8765, help="porta local (padrão 8765)")
    p_pai.set_defaults(func=_cmd_painel)

    p_rep = sub.add_parser("reputacao", help="consulta o hash de um arquivo no VirusTotal (só o hash sai)")
    p_rep.add_argument("arquivo")
    p_rep.set_defaults(func=_cmd_reputacao)

    p_q = sub.add_parser("quarentena", help="lista, isola, restaura ou apaga itens da quarentena")
    sub_q = p_q.add_subparsers(dest="acao", required=True)
    sub_q.add_parser("listar", help="mostra o que está na quarentena")
    q_iso = sub_q.add_parser("isolar", help="manda um arquivo para a quarentena")
    q_iso.add_argument("alvo", metavar="arquivo")
    q_iso.add_argument("--motivo", default="isolado manualmente")
    q_res = sub_q.add_parser("restaurar", help="devolve um item ao lugar de origem")
    q_res.add_argument("alvo", metavar="id")
    q_res.add_argument("--destino", help="restaura em outro lugar")
    q_res.add_argument("--forcar", action="store_true", help="sobrescreve se já existir arquivo no destino")
    q_apa = sub_q.add_parser("apagar", help="apaga um item DE VEZ (pede --sim)")
    q_apa.add_argument("alvo", metavar="id")
    q_apa.add_argument("--sim", action="store_true", help="confirma que quer apagar para sempre")
    p_q.set_defaults(func=_cmd_quarentena)

    p_his = sub.add_parser("historico", help="mostra os escaneamentos gravados no banco de dados")
    p_his.add_argument("visao", nargs="?", default="ultimos",
                       choices=["ultimos", "ver", "motores", "reincidentes"])
    p_his.add_argument("numero", nargs="?", type=int, help="número do escaneamento (só para: ver)")
    p_his.add_argument("--limite", type=int, default=10, help="máximo de linhas (padrão 10)")
    p_his.set_defaults(func=_cmd_historico)

    p_sql = sub.add_parser("sql", help="roda uma consulta SQL sua no histórico (só leitura)")
    p_sql.add_argument("consulta", help='ex: "SELECT * FROM escaneamentos"')
    p_sql.add_argument("--limite", type=int, default=50, help="máximo de linhas mostradas (padrão 50)")
    p_sql.set_defaults(func=_cmd_sql)

    p_mot = sub.add_parser("motores", help="lista os motores e o status de cada um")
    p_mot.set_defaults(func=_cmd_motores)

    p_hash = sub.add_parser("hash", help="mostra o MD5, SHA-1 e SHA-256 de um arquivo")
    p_hash.add_argument("arquivo")
    p_hash.set_defaults(func=_cmd_hash)

    p_cab = sub.add_parser("cabecalho", help="mostra os primeiros bytes (hex) e o tipo real")
    p_cab.add_argument("arquivo")
    p_cab.add_argument("--bytes", type=int, default=32, help="quantos bytes mostrar (padrão 32)")
    p_cab.set_defaults(func=_cmd_cabecalho)

    p_pe = sub.add_parser("pe", help="raio-X de um executável do Windows (seções e imports)")
    p_pe.add_argument("arquivo")
    p_pe.set_defaults(func=_cmd_pe)

    p_yara = sub.add_parser("yara", help="mostra quais regras YARA casaram e onde")
    p_yara.add_argument("arquivo")
    p_yara.set_defaults(func=_cmd_yara)

    p_fz = sub.add_parser("fuzzy", help="hash ssdeep; com 2 arquivos, mostra a semelhança")
    p_fz.add_argument("arquivos", nargs="+", metavar="arquivo", help="1 ou 2 arquivos")
    p_fz.set_defaults(func=_cmd_fuzzy)

    p_scr = sub.add_parser("script", help="lista os indícios de um script e os pontos de cada um")
    p_scr.add_argument("arquivo")
    p_scr.set_defaults(func=_cmd_script)

    p_ent = sub.add_parser("entropia", help="desenha a entropia do arquivo, trecho por trecho")
    p_ent.add_argument("arquivo")
    p_ent.add_argument("--linhas", type=int, default=16, help="máximo de linhas do gráfico")
    p_ent.set_defaults(func=_cmd_entropia)

    p_ass = sub.add_parser("adicionar-assinatura", help="coloca o hash de um arquivo na base")
    p_ass.add_argument("arquivo")
    p_ass.add_argument("--nome", required=True, help="nome da ameaça (ex: Teste.Meu.Virus)")
    p_ass.add_argument("--fuzzy", action="store_true", help="grava a assinatura ssdeep (Aula 6) em vez do sha256")
    p_ass.set_defaults(func=_cmd_adicionar_assinatura)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, OSError, sqlite3.Error, quarentena.ErroQuarentena, historico.ErroHistorico, ErroReputacao) as erro:
        print(f"erro: {erro}", file=sys.stderr)
        return 3
