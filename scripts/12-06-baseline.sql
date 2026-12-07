-- 12-06 baseline metrics. Read-only.
-- Usage:
--   psql "$ARTEX_PG_DSN" -f scripts/12-06-baseline.sql

\echo '== task summary =='
SELECT t.id,
       t.status,
       COALESCE(t.finish_reason,'') AS finish_reason,
       COUNT(DISTINCT CASE WHEN n.kind='goal' THEN n.id END) AS goals,
       COUNT(DISTINCT CASE WHEN n.kind='goal' AND n.state='met' THEN n.id END) AS goals_met,
       COUNT(DISTINCT CASE WHEN n.kind='intent' THEN n.id END) AS intents,
       COUNT(DISTINCT CASE WHEN n.kind='finding' THEN n.id END) AS findings
FROM tasks t
LEFT JOIN exploration_nodes n ON n.exploration_id=t.exploration_id
WHERE t.id BETWEEN 3280 AND 3288 AND t.deleted_at IS NULL
GROUP BY t.id,t.status,t.finish_reason
ORDER BY t.id;

\echo '== finding triage =='
SELECT t.id AS task_id,
       f.triage_state,
       f.severity,
       COUNT(*) AS n
FROM findings f
JOIN tasks t ON t.id=f.task_id
WHERE t.id BETWEEN 3280 AND 3288
GROUP BY t.id,f.triage_state,f.severity
ORDER BY t.id,f.triage_state,f.severity;

\echo '== traffic bindings =='
SELECT COUNT(*) AS finding_traffic_bindings
FROM finding_traffic_bindings b
JOIN findings f ON f.id=b.finding_id
JOIN tasks t ON t.id=f.task_id
WHERE t.id BETWEEN 3280 AND 3288;
SELECT COUNT(*) AS traffic_evidence_snapshots
FROM traffic_evidence_snapshots;

\echo '== llm usage =='
SELECT t.id AS task_id,
       COALESCE(SUM(u.input_tokens),0) AS input_tokens,
       COALESCE(SUM(u.output_tokens),0) AS output_tokens,
       COUNT(*) AS calls
FROM tasks t
LEFT JOIN llm_usage u ON COALESCE(u.task_id,'')=t.id::text OR u.exploration_id=t.exploration_id
WHERE t.id BETWEEN 3280 AND 3288
GROUP BY t.id
ORDER BY t.id;

\echo '== activity failures =='
SELECT t.id AS task_id,
       COUNT(*) FILTER (WHERE a.is_error) AS error_events,
       COUNT(*) FILTER (WHERE a.kind='tool_result') AS tool_results
FROM tasks t
JOIN activity a ON a.exploration_id=t.exploration_id
WHERE t.id BETWEEN 3280 AND 3288
GROUP BY t.id
ORDER BY t.id;

\echo '== verifying samples =='
SELECT f.id, f.vulnclass, f.severity, left(f.summary,120) AS summary,
       COALESCE(f.triage_refs::text,'[]') AS triage_refs,
       left(f.triage_reason,120) AS triage_reason
FROM findings f
JOIN tasks t ON t.id=f.task_id
WHERE t.id=3287 AND f.triage_state='verifying'
ORDER BY f.id;
