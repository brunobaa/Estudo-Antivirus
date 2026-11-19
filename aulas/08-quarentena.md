# Aula 8: Quarentena (início do Módulo 2: Proteção ativa)

## 1. A ideia em uma frase

> Até aqui o antivírus **avisava**. Agora ele **age**: tira o arquivo perigoso de
> circulação, sem destruí-lo, porque antivírus também erra.

```
  Módulo 1 (Aulas 0-7)                    Módulo 2 (a partir de hoje)
  ┌──────────────────────┐                ┌──────────────────────────────┐
  │ 🔍 detecta           │                │ 🔍 detecta                   │
  │ 📋 mostra relatório  │      ──►       │ 🔒 isola na quarentena       │
  │ 🙋 usuário que se    │                │ ↩️  restaura se foi engano    │
  │    vire              │                │ 🗑️  apaga de vez se confirmado│
  └──────────────────────┘                └──────────────────────────────┘
```

## 2. Por que não simplesmente apagar?

Lembra da `kernel32.dll` acusada na Aula 4? Se o antivírus apagasse tudo que
acusa, um falso positivo podia **quebrar o Windows**. Já aconteceu com
antivírus de verdade: atualizações com assinaturas erradas que apagaram arquivos
do sistema e deixaram milhares de computadores sem iniciar.

```
  apagar direto:     falso positivo ──► arquivo perdido para sempre 😱
  quarentena:        falso positivo ──► "restaurar" e pronto ✅
```

## 3. As 5 etapas de isolar (a ordem importa!)

```
     arquivo.exe
         │
         │ 1. lê os bytes
         ▼
      [bytes] ──2. embaralha (XOR)──► quarentena/a1b2c3d4.quar
         │
         └──────3. anota tudo──────► quarentena/a1b2c3d4.json
                                     { caminho original, sha256, tamanho,
                                       data, motivo (quais motores acusaram) }
         │
         │ 4. CONFERE: desembaralha a cópia e compara o sha256
         │    ┌──── não bateu? ──► desfaz tudo, o original FICA ⚠️
         ▼    │
     5. só então APAGA o original
```

O passo 4 vem **antes** do 5 de propósito. Se o disco estiver cheio ou der algum
erro no meio do caminho, o pior que acontece é o arquivo continuar onde estava.
Nunca acontece de perder o original **e** ficar sem a cópia. Em sistemas, isso se
chama fazer as operações numa **ordem segura**.

## 4. Por que embaralhar? O XOR

Guardar o arquivo do jeito que ele veio teria três problemas:
- alguém poderia abrir ou executar por engano;
- outros antivírus (o Defender!) iriam detectá-lo de novo, agora dentro da nossa pasta;
- o conteúdo ficaria legível (padrões de malware, textos).

A solução é a operação **XOR** (ou-exclusivo), byte a byte, com uma chave:

```
  original:  0100 1101   'M'
  chave:     0101 0011   'S'
             ─────────  XOR (1 quando os bits são diferentes)
  guardado:  0001 1110   ← não é mais 'M', nem nada reconhecível

  guardado:  0001 1110
  chave:     0101 0011
             ─────────  XOR de novo, com a MESMA chave
  volta:     0100 1101   'M'  ✅
```

A propriedade mágica: **(A ⊕ K) ⊕ K = A**. A mesma função serve para embaralhar
e para desembaralhar.

> ⚠️ **XOR com chave conhecida NÃO é criptografia segura.** A chave está no
> próprio código-fonte. O objetivo aqui é **neutralizar** o arquivo, não esconder
> segredo. O Windows Defender faz algo parecido na quarentena dele.

### O truque de desempenho (e a armadilha)

Fazer XOR byte a byte em Python é lento. O código transforma os dados e a chave
em **dois números gigantes** e faz um único XOR entre eles:

```
  int.from_bytes(dados) ^ int.from_bytes(chave_repetida)  →  .to_bytes(tamanho)
```

A armadilha: números não guardam **zeros à esquerda** (`007` vira `7`). Se o
arquivo começar com bytes `00`, eles sumiriam! A correção é sempre passar o
tamanho original no `.to_bytes(len(dados), ...)`. Existe um teste só para isso:
`test_zeros_no_comeco_nao_se_perdem`.

## 5. Restaurar com segurança

```
  quarentena/a1b2c3d4.quar
         │ desembaralha
         ▼
      [bytes] ──► sha256 bate com o .json?
                    ├── NÃO ──► ❌ "o arquivo na quarentena foi alterado"
                    │           (corrompido ou adulterado: não restaura)
                    ▼ SIM
         já existe arquivo no destino?
                    ├── SIM ──► ❌ recusa (só com --forcar)
                    ▼ NÃO
         grava no lugar original ↩️ e tira da quarentena
```

O **sha256 da Aula 1** voltou como **verificação de integridade**: ele garante
que o que sai da quarentena é exatamente o que entrou. É o mesmo uso que redes
fazem de checksums para detectar pacotes corrompidos.

## 6. Quando o antivírus age sozinho?

```
  python -m superav escanear pasta --quarentena

  🚨 MALICIOSO  ──► isola automaticamente (certeza alta)
  🟡 SUSPEITO   ──► só avisa: o usuário decide
  ✅ LIMPO      ──► não mexe
```

Esta é uma decisão de projeto importante: **agir sozinho só com certeza alta**.
Um 🟡 pode ser um instalador legítimo empacotado (Aula 3) ou um ZIP renomeado por
engano (Aula 2). Isolar sozinho tudo que é suspeito irritaria o usuário, e um
antivírus que irrita acaba desinstalado.

## 7. Apagar de vez pede confirmação

```
  python -m superav quarentena apagar a1b2c3d4
  ⚠️  isto apaga DE VEZ o item a1b2c3d4 (...).
     Não tem como desfazer. Para confirmar, repita com --sim

  python -m superav quarentena apagar a1b2c3d4 --sim
  🗑️  item a1b2c3d4 apagado definitivamente
```

Ações **irreversíveis** devem exigir uma confirmação explícita. É um princípio
de interface que vale para qualquer sistema.

## 8. Mão na massa (SEMPRE com cópias!)

> ⚠️ O `--quarentena` **tira arquivos do lugar**. Se você rodar direto em
> `amostras\`, as amostras somem da pasta. Elas estão no Git, então
> `git checkout amostras` traz de volta, mas o melhor é treinar com cópias:

```powershell
.venv\Scripts\Activate.ps1

# 1. faça uma cópia das amostras
Copy-Item -Recurse amostras\teste $env:TEMP\treino-quarentena

# 2. escaneie a cópia com a quarentena ligada
python -m superav escanear $env:TEMP\treino-quarentena --so-ameacas --quarentena

# 3. veja o que foi isolado (anote um id)
python -m superav quarentena listar

# 4. restaure um item, ou apague de vez outro
python -m superav quarentena restaurar <id>
python -m superav quarentena apagar <id> --sim
```

A quarentena fica em `super-antivirus\quarentena\` (ignorada pelo Git).

## 9. Exercícios

1. Isole uma cópia do `falso-virus.txt` e abra o `.quar` no Bloco de Notas. Dá para
   ler alguma coisa? Rode `python -m superav escanear quarentena` e veja se algum
   motor ainda acusa o arquivo embaralhado.
2. Abra um `.json` da quarentena. Que informações ele guarda e para que serve cada uma?
3. Adultere um `.quar` (mude um caractere no Bloco de Notas) e tente restaurar. O que
   acontece? Qual aula explica por que **um único byte** é suficiente?
4. Por que o código confere a cópia (passo 4) **antes** de apagar o original (passo 5)?
   O que poderia dar errado na ordem inversa?
5. Desafio: hoje dois itens isolados no mesmo segundo podem aparecer fora de ordem no
   `listar`. Como você deixaria a ordem sempre estável? (Dica: o que mais dá para usar
   como critério de desempate?)

**Próxima aula → Aula 9: Proteção em tempo real (vigiar pastas e escanear na hora).**
