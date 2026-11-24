# Aula 9: Proteção em tempo real

## 1. A ideia em uma frase

> Em vez de esperar o usuário pedir um scan, o antivírus **fica de olho** e analisa
> cada arquivo no instante em que ele aparece.

```
  scan manual (Aulas 1-8)                 tempo real (hoje)
  ┌──────────────────────────┐            ┌──────────────────────────────┐
  │ usuário baixa vírus      │            │ usuário baixa vírus          │
  │ usuário abre vírus 💥    │            │ ~1 s depois: 🚨 + 🔒 isolado  │
  │ ...dias depois...        │            │ usuário nem chega a abrir ✅  │
  │ "python -m superav       │            │                              │
  │  escanear" → tarde demais│            │                              │
  └──────────────────────────┘            └──────────────────────────────┘
```

O "escudo" do Windows Defender, que a Microsoft chama de *proteção em tempo real*,
é exatamente isso, só que bem mais profundo (veja a seção 7).

## 2. Como o programa fica sabendo que um arquivo apareceu?

### Jeito ingênuo: perguntar o tempo todo (polling)

```
  a cada segundo:  "tem arquivo novo?" → lista a pasta inteira → compara
                   "tem arquivo novo?" → lista a pasta inteira → compara
                   ...
  ❌ gasta CPU e disco à toa, e é lento em pastas grandes
```

### Jeito certo: o sistema operacional avisa (eventos)

```
  programa ──► SO: "me avise quando algo mudar nesta pasta"
                        │
           (programa dorme, sem gastar nada)
                        │
  SO ──► programa: "criado: foto.jpg"      ◄── só quando acontece de verdade
```

Cada sistema tem a sua API para isso: no Windows é `ReadDirectoryChangesW`, no
Linux é `inotify` e no macOS é `FSEvents`. A biblioteca **watchdog** esconde
essas diferenças e entrega os mesmos eventos em qualquer um deles. É a mesma ideia
de **interrupção versus polling** que aparece em redes e em sistemas
operacionais.

## 3. A arquitetura: quem escuta x quem decide

```
    sistema operacional            watchdog              Vigia (nosso código)
  ┌─────────────────────┐   evento   ┌─────────┐ notificar ┌──────────────────────┐
  │ "arquivo criado"    │ ─────────► │ Ouvinte │ ────────► │ pendentes:           │
  │ "arquivo modificado"│            └─────────┘           │  {caminho: horário}  │
  │ "arquivo movido"    │       (outra thread!)            └──────────┬───────────┘
  └─────────────────────┘                     1 s sem eventos novos?  │
                                                                      ▼
                                     7 motores do Módulo 1 ──► veredito
                                                                      │ 🚨 e --quarentena?
                                                                      ▼
                                                           quarentena (Aula 8)
```

Separar quem **escuta** (o `_Ouvinte`, preso ao watchdog) de quem **decide** (o
`Vigia`, Python puro) foi o que permitiu testar quase tudo sem eventos de verdade
(seção 6).

## 4. O problema dos eventos repetidos (e a solução: esperar ficar quieto)

Um arquivo **não** aparece de uma vez. Um download de 50 MB gera dezenas de eventos:

```
  tempo ──────────────────────────────────────────────────────────────────►
  eventos:  criado  mod  mod  mod  mod  mod  mod  mod  mod         (silêncio)
            │       │    │    │    │    │    │    │    │
  se analisasse a cada evento:
            🔍 arquivo pela metade!  🔍  🔍  🔍  🔍  ...  ❌ 9 scans, os primeiros inúteis

  esperando 1 s de silêncio (debounce):
            ⏳──reinicia──reinicia──reinicia──...──reinicia──1 s──► 🔍  ✅ 1 scan, arquivo completo
```

Cada evento novo **reinicia a contagem**. Só quando o arquivo passa 1 segundo sem
mudar ele é analisado. Essa técnica se chama **debounce**, palavra que vem dos
botões eletrônicos que "quicam" e geram vários sinais num único clique.

### Mais três proteções contra trabalho repetido

```
  1. downloads incompletos ──► "filme.mp4.crdownload", ".part", ".tmp": ignorados
                               (o navegador renomeia no fim, e o evento "movido"
                                avisa o NOVO nome, que aí sim é analisado)

  2. mesmo conteúdo ─────────► guarda o sha256 (Aula 1!) da última análise:
                               evento repetido com o mesmo conteúdo = não analisa

  3. a própria quarentena ───► nunca é vigiada, senão o antivírus analisaria o
                               que ele mesmo acabou de isolar
```

### Arquivo "preso"

Às vezes o arquivo ainda está aberto por outro programa (o Windows dá
`PermissionError`). O vigia não desiste: põe o arquivo de volta na fila e tenta
de novo depois.

## 5. A demonstração ao vivo

Liguei o vigia numa pasta "Downloads" temporária e fui jogando arquivos lá dentro:

```
  👁️  Vigiando <temp>\Downloads (🔒 com quarentena automática)

  [23:26:12] ✅ LIMPO            Downloads\ola.txt
  [23:26:14] 🟡 SUSPEITO         Downloads\documento.pdf
             └─ Tipo real (magic bytes): é um arquivo ZIP disfarçado de .pdf
  [23:26:15] 🚨 MALICIOSO        Downloads\foto.jpg.exe
             └─ Tipo real (magic bytes): extensão dupla .jpg.exe esconde um executável...
             └─ Regras YARA: regra(s): Executavel_Pequeno_Demais
             🔒 isolado na quarentena (id 24e4d74e)
  [23:26:17] 🚨 MALICIOSO        Downloads\fatura.txt     ◄── chegou como .crdownload,
             └─ Regras YARA: regra(s): Nota_De_Resgate        só foi analisado ao ser
             🔒 isolado na quarentena (id e2a9a850)          renomeado

  sobrou em Downloads: ['documento.pdf', 'ola.txt']
```

Reparou? **Todos os módulos trabalhando juntos**: os motores das Aulas 1-7
decidem, a quarentena da Aula 8 age, e o vigia de hoje faz tudo acontecer sozinho.

## 6. Testando código que depende do tempo: o relógio de mentira

Testar "espera 1 segundo" com `time.sleep(1)` deixaria os testes lentos e
**instáveis**: num computador ocupado, 1 segundo pode virar 1,3. A solução é o
`Vigia` receber o relógio como parâmetro:

```python
  vigia = Vigia(..., relogio=time.monotonic)      # de verdade
  vigia = Vigia(..., relogio=RelogioDeMentira())  # nos testes

  relogio.avancar(0.5)   →  "passou meio segundo", instantaneamente
```

Isso se chama **injeção de dependência**: em vez de o código buscar sozinho a
hora, ela é **entregue** a ele, e o teste pode entregar uma hora controlada.
Resultado: 13 dos 14 testes da aula rodam em milissegundos e sempre dão o mesmo
resultado.

O único teste com o watchdog de verdade (`TesteDeVerdade`) foi rodado **5 vezes
seguidas** para conferir que não é instável. Um teste que às vezes passa e às
vezes falha (*flaky*) é pior do que nenhum, porque ensina a equipe a ignorar
testes vermelhos.

### Threads e a trava

O watchdog chama o `notificar` de **outra thread**, enquanto a thread principal
lê a mesma lista no `prontos`. Duas threads mexendo no mesmo `dict` ao mesmo tempo
podem corromper os dados, então o acesso passa por uma trava (`threading.Lock`):

```
  thread do watchdog:   notificar() ──┐
                                      ├──► 🔒 um de cada vez ──► pendentes{}
  thread principal:     prontos()  ───┘
```

## 7. O que um antivírus de verdade faz a mais

| Nosso vigia | Antivírus comercial |
|---|---|
| Vê o arquivo **depois** que ele foi gravado | Um **driver no kernel** intercepta a abertura e pode **bloquear antes** de executar |
| Uma pasta (e subpastas) | O disco inteiro |
| Espera 1 s de silêncio | Analisa no momento em que o arquivo é aberto ou executado |
| Python, alguns ms por arquivo | Código nativo e muito cache para não deixar o PC lento |

Existe uma corrida entre o vigia e o usuário: se ele der dois cliques no arquivo
dentro daquele 1 segundo, o nosso vigia chega atrasado. Por isso os antivírus de
verdade ficam **dentro** do sistema operacional, no caminho de toda abertura de
arquivo, e não apenas observando de fora.

## 8. Mão na massa

```powershell
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# 1. crie uma pasta de treino e ligue o vigia (deixe este terminal aberto)
mkdir $env:TEMP\treino-vigia
python -m superav vigiar $env:TEMP\treino-vigia --quarentena

# 2. em OUTRO terminal, copie amostras para lá e veja o primeiro reagir
Copy-Item amostras\teste\falso-virus.txt $env:TEMP\treino-vigia
Copy-Item amostras\limpos\ola.txt       $env:TEMP\treino-vigia

# 3. Ctrl+C no primeiro terminal para parar
```

> ⚠️ Pode vigiar a sua pasta de Downloads de verdade, mas **sem** `--quarentena`
> no começo. Assim você vê o que ele acusaria antes de deixá-lo agir sozinho.

## 9. Exercícios

1. Rode o vigia com `--espera 5` e copie um arquivo. Quanto tempo ele demora para
   analisar? Por que esperar mais deixa a análise mais segura, mas também mais arriscada?
2. Abra um `.txt` dentro da pasta vigiada no Bloco de Notas, mude uma letra e salve.
   Ele é analisado de novo? E se você salvar sem mudar nada?
3. Copie 20 arquivos de uma vez para a pasta vigiada. Todos são analisados? Em que ordem?
4. Por que o `_Ouvinte` trata o evento "movido" usando o **destino** (`dest_path`) e
   não a origem? Pense no que o navegador faz no fim de um download.
5. Desafio: hoje, se o usuário apagar um arquivo enquanto ele espera na fila, o
   vigia simplesmente ignora. Como você faria para mostrar "arquivo removido antes
   da análise" no terminal? Em que parte do código mexeria?

**Próxima aula → Aula 10: Conexões de rede suspeitas (a aula que junta o antivírus com Redes!).**
