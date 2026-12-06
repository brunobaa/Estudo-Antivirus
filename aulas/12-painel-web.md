# Aula 12: Painel web (e o fechamento do Módulo 2)

## 1. A ideia em uma frase

> Tudo que o antivírus sabe (histórico, quarentena, motores) numa página no
> navegador. E, de bônus, a aula mais importante de **segurança web** do projeto.

```
   navegador ──HTTP GET /──► Flask (127.0.0.1:8765) ──► histórico (SQLite, SÓ LEITURA)
       ▲                          │                 ├─► quarentena (listar / restaurar)
       └────── HTML ──────────────┘                 └─► motores (o que está pronto)
```

```powershell
python -m superav painel
# abra http://127.0.0.1:8765 no navegador
```

## 2. Como uma página chega no navegador (revisão de Redes)

```
  navegador                                          Flask
  ────────                                           ─────
  GET /escaneamento/3 HTTP/1.1          ────────►    rota @app.get("/escaneamento/<int:numero>")
  Host: 127.0.0.1:8765                                    │
  Cookie: session=...                                     ▼
                                                     SQL no histórico → dados
                                                          │
                                                          ▼
                                                     template Jinja (escaneamento.html)
  HTTP/1.1 200 OK                       ◄────────         │
  Content-Type: text/html                                 ▼
  Content-Security-Policy: ...                       HTML pronto
  <html>...</html>
```

- **Rota**: qual função responde a qual endereço (`/`, `/quarentena`, `/motores`...).
- **Template**: HTML com "buracos" (`{{ e.alvo }}`) que o Jinja preenche com os dados.
- **GET** só lê. **POST** muda alguma coisa (restaurar um item).

## 3. A virada: o antivírus agora pode ser ATACADO

Até a Aula 11, o antivírus só **saía** para a rede (VirusTotal). O painel é a
primeira parte que **escuta**, e quem escuta pode ser atacado. Cada ameaça
abaixo tem uma defesa no código (procure 🛡️ em `superav/painel/__init__.py`):

```
  ameaça                                     defesa
  ────────────────────────────────────────   ──────────────────────────────────────────
  1. outro PC da rede abre o painel          escuta SÓ em 127.0.0.1
  2. site malicioso "vira" 127.0.0.1         confere o cabeçalho Host
     (DNS rebinding)
  3. site malicioso faz o SEU navegador       token CSRF em todo formulário
     mandar "restaurar" (CSRF)
  4. arquivo chamado <script>...</script>    Jinja escapa tudo (XSS)
  5. id "../../Documentos" na URL            id validado (8 hexadecimais) no painel E no núcleo
  6. bug no painel apaga o histórico         banco aberto em modo SÓ LEITURA
  7. modo debug do Flask ligado              debug=False sempre (o debug executa código!)
  8. página aberta dentro de um iframe       X-Frame-Options: DENY + CSP
```

### Defesa 1: 127.0.0.1 x 0.0.0.0 (lembra da Aula 10?)

```
  app.run(host="0.0.0.0")      app.run(host="127.0.0.1")  ◄── o nosso
  ┌───────────────────────┐    ┌───────────────────────┐
  │ Wi-Fi  192.168.68.105 │◄─┐ │ Wi-Fi  192.168.68.105 │◄─✗ celular da rede: recusado
  │ loopback 127.0.0.1    │◄─┤ │ loopback 127.0.0.1    │◄─✓ só a própria máquina
  └───────────────────────┘  │ └───────────────────────┘
       qualquer um da rede ──┘
```

Testado de verdade durante a aula: pelo IP da rede local, a conexão foi **recusada**.

### Defesa 2: DNS rebinding e o cabeçalho Host

```
  1. você visita  site-do-atacante.com          (DNS responde: IP do atacante)
  2. a página espera o DNS "expirar" e pede de novo
  3. agora o DNS do atacante responde: 127.0.0.1   😈
  4. o JavaScript da página chama site-do-atacante.com/quarentena
     → o navegador acha que é o MESMO site, mas o pedido vai para o SEU painel!

  defesa: o pedido chega com  Host: site-do-atacante.com  ──► 403 Forbidden
```

### Defesa 3: CSRF (Cross-Site Request Forgery)

```
  site-do-atacante.com tem, escondido:
     <form action="http://127.0.0.1:8765/quarentena/a1b2c3d4/restaurar" method="post">
  e envia sozinho quando você abre a página.
  O SEU navegador manda o pedido, com os SEUS cookies.  😈

  defesa:
     o painel coloca um segredo aleatório em cada formulário:
        <input type="hidden" name="csrf" value="kX3...9Qa">
     e só aceita POST que traga o MESMO segredo da sua sessão.
     O site do atacante não consegue ler esse valor (regra de mesma origem do navegador).
```

A comparação usa `secrets.compare_digest`, que leva o **mesmo tempo** acerte ou
erre. Uma comparação comum (`==`) para no primeiro caractere diferente, e medir o
tempo de resposta poderia revelar o token aos poucos (*timing attack*).

### Defesa 4: XSS (Cross-Site Scripting)

No Linux, um nome de arquivo pode ter `<` e `>`. Imagine que um atacante cria:

```
  <script>roubar()</script>.txt
```

Se o painel colasse o nome direto no HTML, o navegador **executaria** o script.
O Jinja **escapa** tudo automaticamente:

```
  o que está no banco:   <script>alert('xss')</script>.txt
  o que vai no HTML:     &lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;.txt
  o que você vê:         <script>alert('xss')</script>.txt   (como texto, inofensivo)
```

E, por garantia, o cabeçalho `Content-Security-Policy: script-src 'none'` proíbe
**qualquer** script na página. O painel não tem nenhum JavaScript, então não
custa nada desligar.

### Defesa 5: path traversal (um bug que esta aula achou na Aula 8)

O id da quarentena vira um **caminho**: `quarentena/<id>.json`. Pela linha de
comando, quem digita é você. Pela web, o id vem da URL:

```
  /quarentena/../../Documentos/segredo/restaurar
               └──────── id ─────────┘
  → quarentena/../../Documentos/segredo.json   ◄── saiu da pasta da quarentena! 😱
```

Corrigi **nos dois lugares** (defesa em profundidade): a rota do painel só aceita
8 caracteres hexadecimais, **e** o próprio `core/quarentena.py` passou a recusar
qualquer id fora desse formato. Assim, se um dia outra interface chamar a
quarentena, ela já nasce protegida.

### Defesa 6: banco só para leitura

```python
  historico.conectar_leitura()   →   sqlite3.connect("...?mode=ro") + PRAGMA query_only
```

Mesmo que existisse um bug grave no painel, o **próprio SQLite** recusaria
`DELETE`, `UPDATE` ou `DROP` (teste `test_painel_nao_consegue_escrever_no_banco`).
Isso é o **princípio do menor privilégio**: cada parte do programa só tem o poder
de que precisa.

E pelo mesmo princípio, o botão **"apagar de vez"** não existe no painel. Uma ação
sem volta não fica a um clique de distância, e continua só na linha de comando com `--sim`.

## 4. 🔍 Aconteceu na aula: o teste que falhou pelo motivo errado

Um teste mandava `..%2F..%2Fsegredo` como id e esperava **404**. Veio **400**. O ataque
foi barrado, mas por **outra** defesa: o teste pegava o token CSRF lendo o HTML da
página da quarentena, só que com a quarentena **vazia** não existe formulário, e
sem formulário o token não aparece no HTML. O teste mandava um token vazio, e a
defesa CSRF barrava antes de a rota ser testada.

```
  esperado:  token válido ──► rota recusa o id ──► 404   (testa a defesa 5)
  aconteceu: token vazio  ──► CSRF recusa      ──► 400   (testava a defesa 3!)
```

A lição: **um teste que passa (ou falha) pelo motivo errado engana**. Corrigi o
teste para ler o token da **sessão**, e criei outro só para garantir que o token do
formulário é o mesmo da sessão.

## 5. Testando um site sem abrir porta nenhuma

```python
  cliente = criar_app().test_client()
  cliente.get("/", base_url="http://127.0.0.1:8765")          # 200
  cliente.get("/", base_url="http://site-do-atacante.com")    # 403
```

O **cliente de teste** do Flask simula o navegador na memória. São 17 testes, e
metade deles **ataca** o painel. Além disso, rodei o servidor de verdade na
aula: escaneei cópias das amostras para um banco temporário, abri o painel e
conferi tudo pela rede.

```
  vereditos: ✅ limpo 7 · 🟡 suspeito 3 · 🚨 malicioso 7
  itens na página da quarentena: 7
  Host falso: HTTP 403
  acesso pelo IP da rede local (192.168.68.105): recusado
```

## 6. Mão na massa

```powershell
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 1. gere um pouco de histórico (em cópias, por causa da quarentena!)
Copy-Item -Recurse amostras $env:TEMP\treino-painel
python -m superav escanear $env:TEMP\treino-painel --quarentena

# 2. abra o painel e acesse http://127.0.0.1:8765
python -m superav painel
```

## 7. Exercícios

1. Abra o painel e clique num escaneamento. Compare com
   `python -m superav historico ver <n>`. Os dados são os mesmos? São as mesmas consultas SQL?
2. Restaure um item pelo painel. Depois tente abrir `http://127.0.0.1:8765/quarentena/abc/restaurar`
   direto na barra de endereço. Por que dá erro 405 (e não 404 nem 400)?
   (Dica: que método HTTP a barra de endereço usa?)
3. Abra as ferramentas do desenvolvedor (F12) → aba Rede, recarregue a página e
   procure o cabeçalho `Content-Security-Policy`. Leia cada parte dele em voz alta.
4. Por que o painel usa `secrets.compare_digest(enviado, esperado)` e não `enviado == esperado`?
5. Desafio: adicione uma página `/arquivo/<sha256>` que mostre todas as vezes em que um
   conteúdo apareceu (use a consulta de reincidentes como base). Que validação o
   `<sha256>` da URL precisa ter? Escreva um teste que ataque essa rota.

---

# 🎓 Fechamento do Módulo 2: Proteção ativa

```
                          Módulo 1: 7 motores de DETECÇÃO
                                      │ veredito
           ┌──────────────────────────┼──────────────────────────┐
           ▼                          ▼                          ▼
  ┌─────────────────┐       ┌──────────────────┐      ┌────────────────────┐
  │ 9  Tempo real   │       │ 8  Quarentena    │      │ 11 Reputação       │
  │ vigia a pasta e │──🚨──►│ isola, embaralha,│      │ pergunta a ~70     │
  │ chama os motores│       │ restaura         │      │ antivírus (hash)   │
  └─────────────────┘       └────────┬─────────┘      └────────────────────┘
                                     │
  ┌─────────────────┐       ┌────────▼─────────┐      ┌────────────────────┐
  │ 10 Rede         │       │ histórico (SQL)  │◄─────│ 12 Painel web      │
  │ quem conversa   │       │ tudo que já foi  │ lê   │ mostra tudo, com   │
  │ com quem        │       │ visto            │      │ 8 defesas          │
  └─────────────────┘       └──────────────────┘      └────────────────────┘
```

| Aula | O antivírus aprendeu a... | Lição que apareceu de verdade |
|---|---|---|
| 8 Quarentena | agir sem destruir | conferir a cópia ANTES de apagar o original |
| 9 Tempo real | agir sozinho | debounce e o relógio de mentira |
| 10 Rede | olhar além dos arquivos | o Python acha IP de documentação "privado" |
| 11 Reputação | perguntar para o mundo | a trava que desliga a API nos testes |
| 12 Painel | mostrar tudo com segurança | path traversal escondido desde a Aula 8 |

**Próximo módulo → Módulo 3: Entendendo as ameaças (do lado do defensor)**, começando
pela **Aula 13: montando um laboratório isolado** (máquina virtual, rede isolada e
snapshots), o lugar seguro para estudar como os malwares funcionam.
