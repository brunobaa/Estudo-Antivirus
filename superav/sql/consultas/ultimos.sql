-- Últimos escaneamentos, com quantos arquivos de cada veredito.
-- LEFT JOIN: um escaneamento de pasta vazia (sem análises) também aparece.
SELECT e.id,
       e.inicio,
       CASE WHEN e.fim IS NULL THEN 'incompleto' ELSE 'completo' END AS situacao,
       e.origem,
       COUNT(a.id)                              AS arquivos,
       COALESCE(SUM(a.veredito = 3), 0)         AS suspeitos,
       COALESCE(SUM(a.veredito = 4), 0)         AS maliciosos,
       e.alvo
FROM escaneamentos AS e
LEFT JOIN analises AS a ON a.escaneamento_id = e.id
GROUP BY e.id
ORDER BY e.id DESC
LIMIT :limite;
