-- The observer can read only aggregated counts. Keep packet evidence, identity
-- and credentials with the existing AAA roles.
CREATE VIEW monitoring_aaa AS
WITH nodes AS (
    SELECT DISTINCT nas_identifier AS nas, nas_address FROM nas_circuits
), authentication AS (
    SELECT p.nasidentifier AS nas,
           count(*) FILTER (WHERE p.reply = 'Access-Accept') AS accepts,
           count(*) FILTER (WHERE p.reply = 'Access-Reject') AS rejects
    FROM radpostauth p
    JOIN subscriber_circuits c ON c.username = p.username
    JOIN nodes n ON n.nas = p.nasidentifier AND n.nas_address = p.nasipaddress
    GROUP BY p.nasidentifier
), accounting AS (
    SELECT r.nasidentifier AS nas,
           count(*) FILTER (WHERE r.acctstarttime IS NOT NULL) AS starts,
           count(*) FILTER (WHERE r.acctstoptime IS NOT NULL AND r.stop_signature IS NOT NULL) AS stops,
           count(*) FILTER (WHERE r.acctstarttime IS NOT NULL AND r.acctstoptime IS NULL) AS open
    FROM radacct r
    JOIN subscriber_circuits c ON c.username = r.username
    JOIN radius_admissions a ON a.token = r.acctuniqueid AND a.auth_version IS NOT NULL
    GROUP BY r.nasidentifier
), pending AS (
    SELECT a.nas_identifier AS nas, count(*) AS count,
           count(*) FILTER (WHERE a.accepted_at < now() - interval '30 seconds') AS stale
    FROM radius_admissions a
    JOIN subscriber_circuits c ON c.username = a.username
    JOIN subscribers s ON s.username = c.username AND s.status = 'active' AND s.auth_version = a.auth_version
    LEFT JOIN resilience_owners o ON o.username = c.username
    LEFT JOIN radacct r ON r.acctuniqueid = a.token
    WHERE (o.epoch, coalesce(o.enabled, true)) IS NOT DISTINCT FROM (a.owner_epoch, true)
          AND r.acctstarttime IS NULL AND r.acctstoptime IS NULL
    GROUP BY a.nas_identifier
), expected AS (
    SELECT coalesce(o.nas_identifier, c.nas_identifier) AS nas, count(*) AS count
    FROM subscriber_circuits c
    JOIN subscribers s ON s.username = c.username AND s.status = 'active'
    LEFT JOIN resilience_owners o ON o.username = c.username
    WHERE coalesce(o.enabled, true)
    GROUP BY coalesce(o.nas_identifier, c.nas_identifier)
)
SELECT replace(n.nas, 'isp-', '') AS node,
       coalesce(a.accepts, 0) AS accepts, coalesce(a.rejects, 0) AS rejects,
       coalesce(r.starts, 0) AS starts, coalesce(r.stops, 0) AS stops,
       coalesce(r.open, 0) AS open, coalesce(p.count, 0) AS pending,
       coalesce(p.stale, 0) AS stale, coalesce(e.count, 0) AS expected
FROM nodes n
LEFT JOIN authentication a ON a.nas = n.nas
LEFT JOIN accounting r ON r.nas = n.nas
LEFT JOIN expected e ON e.nas = n.nas
LEFT JOIN pending p ON p.nas = n.nas;

REVOKE ALL ON monitoring_aaa FROM PUBLIC;
GRANT SELECT ON monitoring_aaa TO isp_metrics;
