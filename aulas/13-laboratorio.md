# Aula 13: Montando um laboratório isolado (início do Módulo 3)

## 1. A ideia em uma frase

> Malware de verdade só se estuda num lugar onde ele **não consiga machucar nada**:
> uma máquina descartável, sem internet e sem pontes com o seu computador.

Até aqui usamos só amostras **inofensivas** que nós mesmos criamos. O Módulo 3 é
sobre entender ameaças reais, e a primeira regra de qualquer analista é:

```
  ❌ NUNCA no seu computador de verdade
  ✅ SEMPRE dentro de um laboratório isolado
```

## 2. O que é uma máquina virtual

Um **hipervisor** é um programa que finge ser um computador inteiro (processador,
memória, disco, placa de rede) dentro do seu computador.

```
  ┌──────────────────────── seu PC (HOSPEDEIRO / host) ──────────────────────┐
  │  Windows 11 · seus arquivos · senhas salvas · OneDrive · rede de casa   │
  │                                                                          │
  │   ┌─────────────── hipervisor (ex: VirtualBox) ──────────────────┐       │
  │   │  ┌──────────── máquina virtual (CONVIDADA / guest) ───────┐  │       │
  │   │  │ outro Windows, com disco que é só um ARQUIVO no host   │  │       │
  │   │  │ amostra em análise                                     │  │       │
  │   │  └────────────────────────────────────────────────────────┘  │       │
  │   └──────────────────────────────────────────────────────────────┘       │
  └──────────────────────────────────────────────────────────────────────────┘
```

| Tipo | Como roda | Exemplos |
|---|---|---|
| Tipo 1 ("bare metal") | direto no hardware, o próprio sistema roda em cima dele | Hyper-V, VMware ESXi, Xen |
| Tipo 2 ("hospedado") | como um programa comum dentro do seu sistema | VirtualBox, VMware Workstation |

> 💡 O seu Windows é o **11 Home**, que **não** tem Hyper-V nem a *Área Restrita
> do Windows* (Windows Sandbox): os dois são só do Pro. O caminho para você é o
> **VirtualBox**, que é gratuito e de código aberto.

## 3. A parte de Redes: os modos de rede da VM

Aqui o seu curso de Redes vira ferramenta de segurança. A placa de rede da VM é
virtual, e você escolhe **onde ela "liga o cabo"**:

```
  BRIDGE (ponte)             NAT                       HOST-ONLY / INTERNA      NÃO CONECTADA
  ──────────────             ───                       ───────────────────      ─────────────
  VM ── rede de casa         VM ── NAT ── internet     VM ── VM de análise      VM
        (pega IP do              (sai "disfarçada"           (rede só das VMs,      (sem rede
         roteador, como          com o IP do host)           sem roteador)          nenhuma)
         outro PC)
  ❌ vê seu celular,         ❌ fala com a internet    ✅ isolada                ✅ isolada
     sua impressora,           (o malware "liga      (dá para simular         (o mais seguro
     seu PC...                  para casa")           internet falsa)           para começar)
```

- **Bridge** é o pior caso: a amostra fica na **mesma rede** que todos os seus
  aparelhos e pode tentar se espalhar (é o que faz um *worm*, assunto da Aula 14).
- **NAT** é o padrão do VirtualBox, e é **perigoso para análise**: o malware
  consegue falar com o servidor do atacante (o C2 da Aula 10).
- **Host-only / rede interna** é o que os analistas usam: dá para ter uma
  segunda VM fingindo ser "a internet", que registra o que a amostra tenta
  acessar sem deixá-la acessar de verdade.
- **Não conectada** é o jeito mais simples e seguro de começar.

## 4. As "pontes" que você precisa desligar

Mesmo sem rede, uma VM tem atalhos para o hospedeiro, feitos para conforto:

```
  ┌──── hospedeiro ────┐                       ┌──── VM ────┐
  │                    │ ◄── pasta compartilhada ──►        │  ❌ desligar
  │                    │ ◄── área de transferência ──►      │  ❌ desligar
  │                    │ ◄── arrastar e soltar ───────►     │  ❌ desligar
  │                    │ ◄── USB passado para a VM ───►     │  ❌ não usar
  └────────────────────┘                       └────────────┘
```

Uma pasta compartilhada é, na prática, **um disco do seu PC aberto para a amostra**.
Um ransomware dentro da VM criptografaria essa pasta no seu PC de verdade.

## 5. Snapshots: voltar no tempo

```
  instalar Windows na VM ──► atualizar ──► instalar ferramentas ──► 📸 SNAPSHOT "limpo"
                                                                          │
           ┌──────────────────────────────────────────────────────────────┘
           ▼
      trazer amostra ──► analisar ──► (a VM ficou infectada) ──► ⏪ restaurar "limpo"
           ▲                                                            │
           └────────────────────────────────────────────────────────────┘
                              próxima análise, sempre começando do zero
```

O snapshot congela o disco e a memória da VM. Depois de cada análise, você volta
ao estado limpo em segundos. **Nunca** analise sem um snapshot tirado antes.

## 6. Onde a amostra NÃO pode morar

Atenção especial ao seu caso: este projeto mora no **OneDrive**.

```
  amostra real salva em ...\OneDrive\...  ──► sincroniza ──► nuvem ──► seu celular, outros PCs 😱
  amostra real commitada no Git           ──► push ──► GitHub público ──► o mundo inteiro 😱
```

Por isso o `.gitignore` deste projeto, desde a Aula 0, só deixa entrar
`amostras/limpos/` e `amostras/teste/`, que são arquivos inofensivos que nós
criamos. Amostras reais vivem **só dentro da VM**.

Duas convenções da área ajudam a não abrir algo por engano:
- trocar a extensão para algo que não executa (`fatura.exe` → `fatura.exe.amostra`);
- guardar e transportar amostras **zipadas com a senha `infected`**. É a convenção
  da comunidade, e o zip impede que antivírus e filtros de e-mail apaguem ou executem o
  arquivo no caminho.

## 7. O verificador: `python -m superav laboratorio`

O comando novo faz o checklist automaticamente. Ele **só lê** informações:

```
  python -m superav laboratorio          (rodado no SEU PC durante a aula)

  ❌  Máquina virtual             parece um computador FÍSICO (Dell Inc. Inspiron 14 7445 2-in-1)
  ❌  Sem internet                existe rota para a internet: a amostra poderia falar com o atacante
  ❌  Rede isolada                2 interface(s) ativa(s): Ethernet 2, Wi-Fi
  ✅  Sem pastas compartilhadas   nenhum disco de rede ou pasta compartilhada
  📝  Snapshot limpo              tire um snapshot ANTES de trazer qualquer amostra
  📝  Área de transferência...    desligados nas configurações da VM
  📝  Fora do OneDrive/Git        amostras reais nunca em pastas sincronizadas

  ❌ Este ambiente NÃO é um laboratório isolado. Não analise amostras reais aqui.
```

O veredito está **certo**: o seu PC não é laboratório. Dentro de uma VM bem montada,
os três ❌ viram ✅. Nas próximas aulas, esse comando vai ser a **trava** antes de
qualquer análise.

### Como ele descobre cada coisa

```
  "é VM?"           → fabricante/modelo do computador (Get-CimInstance Win32_ComputerSystem)
                      VirtualBox se apresenta como "innotek GmbH / VirtualBox",
                      Hyper-V como "Microsoft Corporation / Virtual Machine"...
  "tem internet?"   → socket UDP + connect("8.8.8.8")
  "interfaces?"     → psutil: placas de rede ligadas com IP fora do 127.x
  "pastas?"         → psutil: discos de rede montados (\\VBOXSVR, SMB, NFS...)
```

> 🔍 **O truque do UDP:** como o UDP **não tem handshake** (Aula 10), chamar
> `connect()` num socket UDP **não envia nenhum pacote**. Ele só pergunta ao
> sistema operacional "por qual placa e rota você mandaria isso?". Se não existir
> rota, dá erro. É um jeito de saber se há internet **sem usar a internet**.

### Uma limitação importante

Algumas amostras usam as mesmas pistas (o fabricante "VirtualBox", por exemplo)
para perceber que estão numa VM e **se comportam como inofensivas** enquanto são
observadas. Por isso a análise nunca termina em "dentro da VM não fez nada,
então é seguro". A Aula 15 volta a esse assunto do lado de quem defende.

## 8. Mão na massa: montando o seu laboratório

Passo a passo (só montar, sem nenhuma amostra ainda):

1. Instale o **VirtualBox** (virtualbox.org).
2. Baixe a ISO oficial do Windows no site da Microsoft (dá para instalar e usar
   sem ativar, o que basta para um laboratório).
3. Crie a VM com 4 GB de RAM e um disco de 60 GB.
4. Instale o sistema **com a rede em NAT** (só para atualizar o Windows e instalar o Python).
5. Instale o Python e copie o Super Antivírus para dentro da VM **pelo GitHub**
   (`git clone`), enquanto ainda há internet.
6. Agora isole:
   - Configurações → Rede → **Não conectado** (ou Rede interna);
   - Geral → Avançado → Área de transferência: **Desabilitado**; Arrastar e soltar: **Desabilitado**;
   - Pastas compartilhadas: **nenhuma**.
7. Dentro da VM, rode `python -m superav laboratorio`. Todos os itens automáticos devem dar ✅.
8. Tire o snapshot **"limpo"**. 📸

## 9. Exercícios

1. Rode `python -m superav laboratorio` no seu PC. Quais itens deram ❌ e por quê?
2. Desenhe (no papel mesmo) os 4 modos de rede da seção 3 e marque, em cada um,
   quem a VM consegue alcançar: a internet, o seu PC, o seu celular, outra VM.
3. Por que uma pasta compartilhada é perigosa mesmo com a VM **sem internet**?
4. Por que o modo **NAT**, o padrão do VirtualBox, não serve para análise, se o
   malware "fica escondido" atrás do IP do hospedeiro?
5. Desafio: se você montar a VM (passo 8), rode o verificador **antes** e **depois** do
   passo 6 e compare as duas saídas. Quais itens mudaram?

**Próxima aula → Aula 14: Anatomia de um malware (vírus, worm, trojan, ransomware e como cada um age).**
