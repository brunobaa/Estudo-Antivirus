-- Mesmo CONTEÚDO (sha256) acusado mais de uma vez, mesmo com outro nome ou pasta.
SELECT substr(f.sha256, 1, 16)      AS sha256,
       COUNT(*)                     AS vezes,
       COUNT(DISTINCT a.caminho)    AS lugares,
       MIN(a.analisado_em)          AS primeira_vez,
       MAX(a.analisado_em)          AS ultima_vez
FROM analises AS a
JOIN arquivos AS f ON f.id = a.arquivo_id
WHERE a.veredito >= 3
GROUP BY f.id
HAVING COUNT(*) > 1
ORDER BY vezes DESC, ultima_vez DESC
LIMIT :limite;
