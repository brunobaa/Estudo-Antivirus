-- Placar: quais motores mais acusam?
SELECT m.codigo AS motor,
       COUNT(*)                                                AS analises,
       SUM(r.veredito = 3)                                     AS suspeitos,
       SUM(r.veredito = 4)                                     AS maliciosos,
       SUM(r.veredito = 1)                                     AS erros,
       ROUND(100.0 * SUM(r.veredito >= 3) / COUNT(*), 1)       AS pct_acusou
FROM resultados AS r
JOIN motores    AS m ON m.id = r.motor_id
GROUP BY m.id
ORDER BY maliciosos DESC, suspeitos DESC, m.aula;
