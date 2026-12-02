# Aula 11: Reputação online

## 1. A ideia em uma frase

> Por que confiar só no nosso antivírus, se dá para perguntar a **~70 antivírus** ao
> mesmo tempo o que eles acham de um arquivo?

O **VirusTotal** (do Google) guarda a opinião de dezenas de antivírus sobre milhões
de arquivos. E dá para perguntar **sem enviar o arquivo**, só com o hash.

```
    nosso PC                                         VirusTotal
  ┌──────────────────────┐   GET /api/v3/files/<sha256>   ┌────────────────────┐
  │ fatura.exe           │   cabeçalho  x-apikey: <chave> │ Kaspersky:  Trojan │
  │   └─► sha256 ────────┼──────────────────────────────► │ Defender:   Trojan │
  │      (64 caracteres) │                                │ ClamAV:     limpo  │
  │                      │ ◄──────────────────────────────┼ ... (~70 motores)  │
  │                      │   JSON: 58 de 72 acusam        │                    │
  └──────────────────────┘                                └────────────────────┘
```

É o **hash da Aula 1** voltando, agora como uma "pergunta" que dá para fazer para o
mundo inteiro.

## 2. Por que só o hash? (privacidade)

```
  enviar o ARQUIVO                         enviar o HASH
  ─────────────────                        ──────────────
  seu contrato.pdf vai para um servidor    "a9149c07...", que sozinho não revela
  e fica disponível para pesquisadores     nada do conteúdo (o hash não dá para
  ❌ vazamento                             "desfazer", lembra da Aula 1?) ✅
```

> ⚠️ Arquivos **enviados** ao VirusTotal ficam disponíveis para empresas de
> segurança. Já aconteceu de documentos confidenciais vazarem assim. O nosso
> antivírus **nunca** envia arquivos.

E ainda tem uma camada a mais: o motor **só consulta tipos arriscados**
(executáveis, scripts, PDFs, documentos com macro). As suas fotos e textos não
saem da máquina nem como hash.

```
  foto.jpg, notas.txt, musica.mp3  ──► ✅ "não consultado (tipo de arquivo de baixo risco)"
  setup.exe, script.ps1, boleto.pdf ─► consulta o VirusTotal
```

## 3. A anatomia de uma chamada de API

É uma requisição **HTTP GET** comum, a mesma que o navegador faz, só que a resposta
é JSON em vez de uma página:

```
  GET https://www.virustotal.com/api/v3/files/a9149c07...e2064 HTTP/1.1
  x-apikey: 0123abcd...                 ◄── a sua chave (identifica você)

  ─── resposta ──────────────────────────────────────────────────
  200 OK          → achou: { "data": { "attributes": {
                       "last_analysis_stats": { "malicious": 58, "undetected": 14, ... },
                       "popular_threat_classification": { "suggested_threat_label": "trojan.x" }
                    } } }
  404 Not Found   → nunca viu esse hash
  401 Unauthorized→ chave errada
  429 Too Many    → passou do limite de consultas
```

Os **códigos de status HTTP** são da camada de aplicação, assunto de Redes. O
nosso código trata cada um de um jeito (`ClienteVT.consultar`).

## 4. A chave da API: o que NUNCA fazer

A chave identifica **você**. Se vazar, outra pessoa gasta o seu limite em seu nome.

```
  ❌ no código-fonte  ──► vai para o GitHub, robôs varrem o GitHub atrás de chaves
  ❌ na linha de comando (--chave XYZ) ──► fica no histórico do terminal e aparece
                                          na lista de processos (lembra da Aula 10?)
  ✅ variável de ambiente  SUPERAV_VT_CHAVE
  ✅ arquivo fora do projeto  C:\Users\<você>\.superav\virustotal.chave
```

Por isso o comando `reputacao` **não** tem uma opção `--chave`. Essa ausência foi proposital.

## 5. Limite de taxa (rate limit) e cache

A API gratuita permite **4 consultas por minuto** (e 500 por dia):

```
  sem controle:   consulta consulta consulta consulta consulta ──► 429 Too Many Requests ❌

  com intervalo:  consulta ─15 s─ consulta ─15 s─ consulta ─15 s─ consulta   ✅
                    ▲
                    _esperar_vez(): se passaram só 4 s, dorme os 11 que faltam
```

E o **cache** evita perguntar duas vezes a mesma coisa:

```
  consulta(sha) ──► está no cache e tem menos de 24 h? ──SIM──► responde na hora (0 s)
                                │ NÃO
                                ▼
                         pergunta ao VirusTotal ──► guarda no cache ──► responde
```

Por que só 24 h? Porque **a opinião muda**: um arquivo novo começa com "0/72" e,
dias depois, quando os laboratórios analisam, vira "45/72". É o mesmo problema da
lista de IPs da Aula 10.

## 6. Como transformar o placar num veredito

```
   0 ────────── 1 ────────────── 5 ─────────────────── 72
   ✅ limpo      🟡 suspeito        🚨 malicioso
                 "poucos acusam,
                  pode ser falso positivo"
```

Por que precisar de **5** antivírus, e não de 1? Porque cada antivírus tem os seus
falsos positivos (lembra da `kernel32.dll` na Aula 4?). Um único acusando sozinho é
comum. Cinco motores independentes concordando já é muito difícil de ser engano.

### "Desconhecido" NÃO é "seguro"

```
  404: o VirusTotal nunca viu este arquivo
     → ✅ "desconhecido no VirusTotal (isso não prova que é seguro)"
```

Um malware criado ontem, feito só para atacar **você**, não vai estar lá. Por isso a
reputação é só **mais um motor** entre oito, e não o juiz final.

## 7. Testando código que fala com a internet, sem internet

```
   ClienteVT(buscar=_buscar_http)          ◄── de verdade: urllib + internet
   ClienteVT(buscar=VirusTotalDeMentira)   ◄── nos testes: responde JSON igualzinho
                                               ao da API v3, na hora
```

É a mesma **injeção de dependência** do relógio da Aula 9. Os testes:

- **nunca** acessam a internet, nem gastam o seu limite;
- testam os erros 401, 429 e 500, que seriam difíceis de provocar de verdade;
- testam o limite de 15 s **sem esperar** (o "dormir" também é de mentira);
- usam um cache em pasta temporária, sem tocar no seu `~\.superav\`.

E existe uma **trava**: o arquivo de testes define `SUPERAV_VT_CHAVE` como vazia, e
vazia quer dizer reputação desligada. Mesmo depois que você configurar a sua chave,
rodar os testes nunca vai consultar o VirusTotal.

### 🔍 Aconteceu na aula

Ao criar a trava, um teste falhou: o que lê a chave **de um arquivo** recebeu
`None`. Era a trava funcionando: a variável vazia manda mais que o arquivo! A
correção foi esse teste específico tirar a variável antes de testar o arquivo.
Foi a prova de que a trava protege mesmo.

## 8. Mão na massa

### Configurando (uma vez só)

1. Crie uma conta gratuita em **virustotal.com**.
2. No seu perfil, copie a **API key**.
3. Salve a chave **sozinha** num arquivo (crie a pasta se não existir):

```powershell
mkdir $HOME\.superav -Force
notepad $HOME\.superav\virustotal.chave     # cole a chave, salve e feche
```

### Usando

```powershell
.venv\Scripts\Activate.ps1

# consulta um arquivo (só o hash sai da máquina)
python -m superav reputacao C:\Windows\System32\notepad.exe

# o scan completo agora usa os 8 motores
python -m superav escanear amostras\teste --so-ameacas
```

> 💡 Uma consulta "boa" para começar: o `notepad.exe` do seu Windows deve dar 0/72 ✅.
> As nossas amostras de teste foram criadas nas aulas, então devem dar
> "desconhecido": ninguém no mundo além de você tem esses arquivos.

## 9. Exercícios

1. Consulte o `notepad.exe` duas vezes seguidas. Na segunda, a fonte mudou para
   "cache local"? Abra o `~\.superav\reputacao.json` e veja o que ficou guardado.
2. Por que as nossas amostras (`falso-virus.txt`, `foto.jpg.exe`...) dão
   "desconhecido" no VirusTotal, mesmo sendo detectadas pelo nosso antivírus?
3. Por que o limite é de 5 antivírus para 🚨? O que aconteceria se fosse 1?
   E se fosse 30?
4. Escaneie a pasta `amostras\teste` com o VirusTotal ligado e cronometre. Por que
   demorou? Rode de novo. Por que a segunda vez foi rápida?
5. Desafio: o VirusTotal também aceita consultar **URLs** e **IPs**. Como você usaria
   isso para melhorar o motor de rede da Aula 10 (consultar os IPs das conexões
   externas)? Que cuidado de privacidade isso exigiria?

**Próxima aula → Aula 12: Painel web (o fim do Módulo 2!).**
