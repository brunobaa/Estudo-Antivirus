-- Esquema do histórico do Super Antivírus (trilha SQL, aula 1), versão 1.
--
--   escaneamentos 1 ──── N analises N ──── 1 arquivos
--                           │ 1
--                           │
--                           N
--                       resultados N ──── 1 motores
--
--   vereditos: tabela de apoio, usada por analises e por resultados

BEGIN IMMEDIATE;

CREATE TABLE IF NOT EXISTS vereditos (
    id   INTEGER PRIMARY KEY,   -- mesma numeração (gravidade) do enum Veredito
    nome TEXT NOT NULL UNIQUE
);

INSERT OR IGNORE INTO vereditos (id, nome) VALUES
    (0, 'PENDENTE'), (1, 'ERRO'), (2, 'LIMPO'), (3, 'SUSPEITO'), (4, 'MALICIOSO');

CREATE TABLE IF NOT EXISTS motores (
    id     INTEGER PRIMARY KEY,
    codigo TEXT NOT NULL UNIQUE,  -- "hash", "yara"...
    nome   TEXT NOT NULL,
    aula   INTEGER NOT NULL
);

-- Cada vez que o antivírus roda. `fim` vazio (NULL) = foi interrompido ou ainda está rodando.
CREATE TABLE IF NOT EXISTS escaneamentos (
    id     INTEGER PRIMARY KEY,
    inicio TEXT NOT NULL,
    fim    TEXT,
    alvo   TEXT NOT NULL,
    origem TEXT NOT NULL CHECK (origem IN ('manual', 'tempo_real'))
);

-- Um CONTEÚDO único. O mesmo arquivo em 3 pastas é 1 linha aqui e 3 em analises.
CREATE TABLE IF NOT EXISTS arquivos (
    id      INTEGER PRIMARY KEY,
    sha256  TEXT NOT NULL UNIQUE CHECK (length(sha256) = 64),
    tamanho INTEGER NOT NULL CHECK (tamanho >= 0)
);

-- Um arquivo visto em um escaneamento.
CREATE TABLE IF NOT EXISTS analises (
    id              INTEGER PRIMARY KEY,
    escaneamento_id INTEGER NOT NULL REFERENCES escaneamentos (id) ON DELETE CASCADE,
    arquivo_id      INTEGER REFERENCES arquivos (id),  -- NULL = não deu para ler o arquivo
    caminho         TEXT NOT NULL,
    veredito        INTEGER NOT NULL REFERENCES vereditos (id),
    analisado_em    TEXT NOT NULL
);

-- O que cada motor disse em cada análise. A chave é COMPOSTA: um motor responde
-- no máximo uma vez por análise.
CREATE TABLE IF NOT EXISTS resultados (
    analise_id INTEGER NOT NULL REFERENCES analises (id) ON DELETE CASCADE,
    motor_id   INTEGER NOT NULL REFERENCES motores (id),
    veredito   INTEGER NOT NULL REFERENCES vereditos (id),
    detalhe    TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (analise_id, motor_id)
);

PRAGMA user_version = 1;

COMMIT;
