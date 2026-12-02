# Aula 10: Conexões de rede suspeitas

## 1. A ideia em uma frase

> Um malware pode até se esconder no disco, mas quase sempre precisa **conversar**
> pela rede: receber ordens, mandar o que roubou, baixar mais código.

```
                   ┌──────────────────────┐
   PC infectado    │ malware.exe          │
                   │  "chegou ordem?"  ───┼──────► servidor de comando (C2)
                   │  "toma as senhas" ───┼──────► do atacante, na internet
                   └──────────────────────┘
```

Esse servidor é o **C2** (*command and control*, comando e controle), e
a conversa periódica "chegou ordem?" se chama **beaconing**. Hoje o antivírus
aprende a olhar **quem está falando com quem**.

## 2. Revisão de Redes: o que é uma conexão?

Todo socket TCP é identificado por **4 números** (mais o protocolo):

```
     processo app.exe (PID 4321)
              │
   ┌──────────┴──────────┐                          ┌──────────────────────┐
   │ 192.168.0.10 : 51234│ ───────── TCP ─────────► │ 142.250.78.4 : 443   │
   └─────────────────────┘                          └──────────────────────┘
     IP local   porta local                           IP remoto  porta remota
                (efêmera, o SO                                   (o serviço:
                 escolhe)                                         443 = HTTPS)
```

O `psutil` pergunta isso ao sistema operacional, que é a mesma informação do
comando `netstat -ano` do Windows, mas já ligada ao **processo** dono de cada socket.

### Os estados que aparecem

```
  servidor                                   cliente
  ─────────                                  ───────
  LISTEN      "esperando alguém ligar"
                       ◄─── SYN ───────────
                       ──── SYN+ACK ──────►     (handshake de 3 vias)
                       ◄─── ACK ───────────
  ESTABLISHED ◄═══════ dados ═══════════►   ESTABLISHED
                       ...fecha...
                                             TIME_WAIT  "espera os últimos
                                                         pacotes atrasados"
  UDP: não tem conexão, então o estado aparece como NONE
```

Na sua máquina, durante a aula, havia **175 sockets**: 65 `ESTABLISHED`,
39 `LISTEN`, 69 `UDP (NONE)` e 2 `TIME_WAIT`. Normal para um PC com navegador,
Discord, OneDrive e o próprio Claude abertos.

## 3. Que tipo de IP é esse? (a biblioteca `ipaddress`)

```
  127.0.0.1 / ::1          loopback     a própria máquina, nunca sai da placa
  0.0.0.0 / ::             "todas"      em LISTEN: aceita conexão de QUALQUER interface
  10.x · 172.16-31.x       privado      rede interna (RFC 1918): sai pela internet
  192.168.x                             só "traduzido" pelo roteador (NAT)
  169.254.x / fe80::       link-local   só no mesmo enlace (sem DHCP, ou IPv6 local)
  224.x / ff00::           multicast    um para muitos (ex: mDNS na porta 5353)
  qualquer outro           público      internet
```

```python
  tipo_de_ip("192.168.0.10")  →  "privado"
  tipo_de_ip("8.8.8.8")       →  "público"
  tipo_de_ip("fe80::1%12")    →  "link-local"   (o %12 é a placa de rede, no Windows)
```

### 🔍 Pegadinha que apareceu na aula

Para a nossa lista negra usei IPs das faixas **reservadas para documentação**
(`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` e `2001:db8::/32`, das
RFC 5737 e 3849). Elas existem justamente para exemplos e **nunca** são usadas na
internet, então não acusamos ninguém de verdade.

Só que o Python diz:

```python
  ipaddress.ip_address("203.0.113.66").is_private  →  True   😮
```

Para o Python, `is_private` significa **"não é roteável na internet"**, e não
apenas "rede de casa". Por isso, nos testes de "programa falando com a internet", usei
IPs públicos reais e conhecidos (`8.8.8.8`, `1.1.1.1`, que são DNS públicos), e os
IPs de documentação só na lista negra. Existe um teste guardando essa lição:
`test_faixas_de_documentacao_nao_sao_publicas`.

## 4. Os indícios que o motor procura

Mesma régua de pontos das Aulas 4 e 7 (`core/pontuacao.py`), agora **por processo**:

```
  ┌──────────────────────────────────────────────────────┬──────┐
  │ conversa com IP/rede da lista negra                  │  +6  │ 🚨 sozinho já é malicioso
  │ programa de Temp/Downloads fala com a internet       │  +3  │
  │ escuta numa porta clássica de backdoor (31337, 4444) │  +3  │
  │ conecta numa porta incomum (4444, 1337, 6667...)     │  +2  │
  │ programa de Temp aceita conexões de fora (0.0.0.0)   │  +2  │
  │ (opcional) o .exe foi acusado pelos 7 motores        │  +6  │
  └──────────────────────────────────────────────────────┴──────┘
    0 ─── 3 ─── 6 ──►   ✅ normal · 🟡 suspeito · 🚨 malicioso
```

### Por que agrupar por processo?

Um navegador abre **dezenas** de conexões. Se cada conexão com um mesmo indício
somasse pontos de novo, qualquer programa ativo viraria 🚨. Por isso o mesmo
indício conta **uma vez só** por processo (`test_mesmo_indicio_em_muitas_conexoes_conta_uma_vez`).

### Listas negras (threat intelligence)

```
  ips-ruins.ips
  ┌──────────────────────────────────────────────┐
  │ 203.0.113.66       Servidor de comando        │  ← IP exato
  │ 198.51.100.0/24    Rede inteira de botnet     │  ← CIDR: 256 endereços
  │ 2001:db8:bad::/48  Rede IPv6                  │  ← IPv6 também
  └──────────────────────────────────────────────┘
       "203.0.113.66 in ip_network('198.51.100.0/24')"  → o Python faz a conta da máscara
```

Empresas e projetos como o **Feodo Tracker** (abuse.ch) publicam listas de IPs de
servidores de comando de verdade, que mudam **todo dia**: o atacante troca de
servidor, e um IP limpo hoje pode ser malicioso amanhã. Por isso listas
assim precisam de atualização constante, o que é parecido com o problema do hash
da Aula 1.

## 5. Juntando com o Módulo 1: `--escanear-exes`

```
  rede ──► processo X tem conexão externa
               │
               └──► caminho do .exe ──► 7 motores (Aulas 1-7) ──► 🚨?  ──► +6 pontos
```

O monitor de rede descobre **quem** está conversando, e os motores de arquivo dizem
se **esse programa** é perigoso. É a defesa em profundidade de novo: rede e
arquivo, uma camada cobrindo a outra.

## 6. Testando sem depender da rede

```
   coletar()  ──► depende da máquina, de quem está aberto... ✗ não dá para testar fixo
                  │
                  ▼  lista de Conexao (dados puros)
   avaliar_processo() ──► só lógica ✅ testada com conexões descritas à mão
```

E o único teste com a rede real é **dentro da própria máquina**: ele abre um
servidor em `127.0.0.1`, conecta nele e confere que o `coletar()` enxerga as duas
pontas (`LISTEN` e `ESTABLISHED`), com o PID do próprio teste.

```
  teste (PID 9876)
   ├── servidor  127.0.0.1:53712  LISTEN
   └── cliente   127.0.0.1:61001 ──► 127.0.0.1:53712  ESTABLISHED   ✅ achou os dois
```

## 7. Limitações

| Limitação | Por quê |
|---|---|
| Só vê o **momento** da coleta | Um beacon que conecta 1 vez por hora quase nunca aparece. Ferramentas reais registram as conexões **ao longo do tempo** |
| Não vê o **conteúdo** | Quase tudo é HTTPS (porta 443), e o malware se esconde no meio do tráfego normal. Analisar conteúdo exige um IDS/proxy na rede |
| Porta incomum é fraca | O atacante pode usar a 443 como todo mundo. Por isso vale só +2 |
| IP muda | Malware moderno usa domínios que trocam de IP (*fast flux*) ou serviços legítimos na nuvem como C2 |

## 8. Mão na massa

```powershell
.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# só os processos suspeitos (o esperado é ✅ nenhum)
python -m superav rede

# todos os processos, até 3 conexões de cada
python -m superav rede --todas --limite 3

# também passa o .exe de cada processo com conexão externa pelos 7 motores
python -m superav rede --escanear-exes

# compare com a ferramenta do Windows
netstat -ano | findstr ESTABLISHED
```

## 9. Exercícios

1. Rode `rede --todas` e escolha três processos. Você sabe o que cada um faz? Para que
   servidor (IP e porta) eles se conectam? Use `nslookup <ip>` para tentar descobrir o nome.
2. Ache um processo em `LISTEN` no `0.0.0.0` e outro no `127.0.0.1`. Qual dos dois um
   outro computador da sua rede consegue alcançar? Por quê?
3. Rode `python -m http.server 4444` num terminal e `rede` em outro. O nosso monitor acusou?
   Quantos pontos? (Depois feche o servidor com Ctrl+C.)
4. Por que um programa em `Downloads` falando com a internet vale +3, mas o mesmo programa
   falando só com `192.168.0.1` vale 0?
5. Desafio: transforme o monitor em "tempo real", rodando a coleta a cada 5 segundos e
   avisando só quando aparecer uma conexão **nova** (que não existia na coleta anterior).
   Que estrutura de dados você usaria para comparar duas coletas?

**Próxima aula → Aula 11: Reputação online (consultar o hash de um arquivo na internet).**
