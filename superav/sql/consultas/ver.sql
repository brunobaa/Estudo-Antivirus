-- O que cada motor acusou em um escaneamento (só suspeito ou malicioso).
SELECT v.nome AS veredito_final,
       a.caminho,
       m.codigo AS motor,
       r.detalhe
FROM analises AS a
JOIN vereditos  AS v ON v.id = a.veredito
JOIN resultados AS r ON r.analise_id = a.id
JOIN motores    AS m ON m.id = r.motor_id
WHERE a.escaneamento_id = :escaneamento
  AND r.veredito >= 3
ORDER BY a.veredito DESC, a.caminho, m.aula;
