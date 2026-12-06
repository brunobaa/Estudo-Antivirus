"""Painel web do Super Antivírus (Aula 12): o histórico e a quarentena no navegador.

    navegador ──HTTP──► Flask (127.0.0.1:8765) ──► histórico (SQLite, SÓ LEITURA)
       ▲                    │                  └─► quarentena (listar / restaurar)
       └──── HTML ──────────┘                  └─► motores (o que está pronto)

O painel é a primeira parte do projeto que ESCUTA NA REDE, então é a primeira
que pode ser atacada pela rede. As defesas estão marcadas com 🛡️ no código.
"""

from __future__ import annotations

import secrets
import sqlite3
from pathlib import Path

from superav.core import historico, quarentena
from superav.core.registro import carregar_motores

try:
    from flask import Flask, abort, flash, redirect, render_template, request, session, url_for
except ImportError:
    Flask = None

PORTA_PADRAO = 8765
HOSTS_PERMITIDOS = {"127.0.0.1", "localhost"}

ROTULOS = {0: "⏳ pendente", 1: "❌ erro", 2: "✅ limpo", 3: "🟡 suspeito", 4: "🚨 malicioso"}
CLASSES = {0: "pendente", 1: "erro", 2: "limpo", 3: "suspeito", 4: "malicioso"}


def ler(sql: str, parametros: dict | None = None) -> list[dict] | None:
    """Roda uma consulta no histórico. None = ainda não existe histórico.

    🛡️ conectar_leitura() abre o banco em modo SÓ LEITURA: mesmo com um bug no
    painel, o SQLite recusa qualquer alteração. E os valores vão como PARÂMETROS
    (:nome), nunca colados no texto do SQL (sem SQL injection).
    """
    try:
        con = historico.conectar_leitura()
    except historico.ErroHistorico:
        return None
    try:
        con.row_factory = sqlite3.Row
        return [dict(linha) for linha in con.execute(sql, parametros or {})]
    finally:
        con.close()


def criar_app() -> "Flask":
    if Flask is None:
        raise RuntimeError("a biblioteca flask não está instalada (pip install flask)")

    app = Flask(__name__, template_folder=str(Path(__file__).parent / "templates"))
    # 🛡️ Chave nova a cada vez que o painel abre: assina o cookie da sessão
    app.secret_key = secrets.token_bytes(32)

    @app.before_request
    def defesas():
        # 🛡️ DNS rebinding: um site malicioso pode fazer o SEU navegador acessar
        # 127.0.0.1 usando o domínio dele. O Host denuncia isso.
        host = request.host.rsplit(":", 1)[0].strip("[]").lower()
        if host not in HOSTS_PERMITIDOS:
            abort(403)
        # 🛡️ CSRF: um site malicioso pode mandar um formulário para cá pelo seu
        # navegador. Só aceita POST com o token secreto que ESTA página gerou.
        if request.method == "POST":
            enviado = request.form.get("csrf", "")
            esperado = session.get("csrf", "")
            if not esperado or not secrets.compare_digest(enviado, esperado):
                abort(400)

    @app.after_request
    def cabecalhos(resposta):
        # 🛡️ Cabeçalhos de segurança: sem scripts de fora, sem abrir dentro de iframe
        resposta.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'none'; frame-ancestors 'none'"
        )
        resposta.headers["X-Frame-Options"] = "DENY"
        resposta.headers["X-Content-Type-Options"] = "nosniff"
        resposta.headers["Referrer-Policy"] = "no-referrer"
        return resposta

    @app.context_processor
    def globais():
        if "csrf" not in session:
            session["csrf"] = secrets.token_urlsafe(32)
        return {"csrf": session["csrf"], "ROTULOS": ROTULOS, "CLASSES": CLASSES}

    @app.get("/")
    def inicio():
        ultimos = ler(historico.consulta("ultimos"), {"limite": 10})
        if ultimos is None:
            return render_template("inicio.html", sem_historico=True)
        totais = ler(
            "SELECT (SELECT COUNT(*) FROM escaneamentos) AS escaneamentos,"
            "       (SELECT COUNT(*) FROM analises)      AS analises,"
            "       (SELECT COUNT(*) FROM arquivos)      AS arquivos"
        )[0]
        por_veredito = ler(
            "SELECT v.id, v.nome, COUNT(a.id) AS total FROM vereditos AS v"
            " LEFT JOIN analises AS a ON a.veredito = v.id GROUP BY v.id ORDER BY v.id"
        )
        maior = max((v["total"] for v in por_veredito), default=0) or 1
        return render_template(
            "inicio.html",
            sem_historico=False,
            totais=totais,
            por_veredito=por_veredito,
            maior=maior,
            ultimos=ultimos,
            placar=ler(historico.consulta("motores")),
            reincidentes=ler(historico.consulta("reincidentes"), {"limite": 5}),
            em_quarentena=len(quarentena.listar()),
        )

    @app.get("/escaneamento/<int:numero>")
    def escaneamento(numero: int):
        achado = ler("SELECT * FROM escaneamentos WHERE id = :id", {"id": numero})
        if not achado:
            abort(404)
        analises = ler(
            "SELECT id, caminho, veredito, analisado_em FROM analises"
            " WHERE escaneamento_id = :id ORDER BY veredito DESC, caminho",
            {"id": numero},
        )
        acusacoes: dict[str, list[dict]] = {}
        for linha in ler(historico.consulta("ver"), {"escaneamento": numero}):
            acusacoes.setdefault(linha["caminho"], []).append(linha)
        return render_template("escaneamento.html", e=achado[0], analises=analises, acusacoes=acusacoes)

    @app.get("/quarentena")
    def ver_quarentena():
        return render_template("quarentena.html", itens=quarentena.listar())

    @app.post("/quarentena/<item_id>/restaurar")
    def restaurar(item_id: str):
        # 🛡️ O id chega pela URL: só 8 caracteres hexadecimais (o núcleo também confere)
        if not quarentena.FORMATO_ID.fullmatch(item_id):
            abort(404)
        try:
            destino = quarentena.restaurar(item_id)
            flash(f"↩️ restaurado em {destino}", "ok")
        except (quarentena.ErroQuarentena, OSError) as erro:
            flash(f"não foi possível restaurar: {erro}", "erro")
        return redirect(url_for("ver_quarentena"))

    @app.get("/motores")
    def motores():
        return render_template("motores.html", motores=carregar_motores())

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    def erro(e):
        return render_template("erro.html", codigo=e.code, nome=e.name), e.code

    return app


def rodar(porta: int = PORTA_PADRAO) -> None:
    """Abre o painel. 🛡️ Só em 127.0.0.1 e com debug DESLIGADO: o modo debug do
    Flask tem um console que executa código Python enviado pelo navegador."""
    criar_app().run(host="127.0.0.1", port=porta, debug=False)
