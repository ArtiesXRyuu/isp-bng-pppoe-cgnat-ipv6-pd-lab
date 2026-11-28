-- Controller-observed DHCPv6 lease and kernel route evidence. Accounting-Start
-- can precede the DHCPv6 exchange and does not establish a live delegation.
CREATE TABLE ipv6_pd_evidence (
    instance uuid NOT NULL,
    deployment uuid NOT NULL,
    generation uuid PRIMARY KEY,
    username text NOT NULL REFERENCES subscribers(username),
    class text NOT NULL REFERENCES radius_admissions(token),
    nas text NOT NULL,
    sid text NOT NULL,
    terminal text NOT NULL,
    station macaddr NOT NULL,
    prefix cidr NOT NULL,
    duid text NOT NULL CHECK (duid ~ '^[0-9a-f]{36}$'),
    server_duid text NOT NULL CHECK (server_duid ~ '^[0-9a-f]{24}$'),
    iaid bigint NOT NULL CHECK (iaid = 1),
    ifindex integer NOT NULL CHECK (ifindex > 0),
    device_group bigint NOT NULL CHECK (device_group > 0),
    observed_at timestamptz NOT NULL,
    activated_at timestamptz NOT NULL,
    confirmed_until timestamptz NOT NULL,
    preferred_until timestamptz NOT NULL,
    valid_until timestamptz NOT NULL,
    retired_at timestamptz,
    source text NOT NULL DEFAULT 'odhcp6c-and-bng-route'
        CHECK (source = 'odhcp6c-and-bng-route'),
    CHECK (family(prefix) = 6 AND masklen(prefix) = 56),
    CHECK ((nas = 'isp-bng-01' AND prefix <<= '2001:db8:1000::/49'::cidr)
        OR (nas = 'isp-bng-02' AND prefix <<= '2001:db8:1000:8000::/49'::cidr)),
    CHECK (observed_at <= activated_at AND activated_at <= confirmed_until AND confirmed_until < valid_until
        AND preferred_until <= valid_until),
    CHECK (retired_at IS NULL OR retired_at >= observed_at)
);
CREATE INDEX ipv6_pd_prefix_idx ON ipv6_pd_evidence(instance, prefix, observed_at);

CREATE FUNCTION lookup_ipv6_delegation(scope uuid, delegated cidr, at_time timestamptz)
RETURNS TABLE(result text, username text, class text, candidates bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
    WITH possible AS (
        SELECT p.username, p.class,
               (r.complete AND at_time >= r.observed_start AND at_time < r.observed_stop
                   AND at_time >= p.activated_at AND at_time < p.confirmed_until) IS TRUE AS verified
        FROM ipv6_pd_evidence p
        LEFT JOIN radius_ipv4_intervals r ON (r.class, r.username, r.nasidentifier, r.acctsessionid)
            = (p.class, p.username, p.nas, p.sid)
        WHERE p.instance = scope AND p.prefix = delegated AND at_time >= p.observed_at
          AND at_time < LEAST(p.valid_until, p.retired_at)
    ), totals AS (
        SELECT count(*) AS n, count(*) FILTER (WHERE verified) AS v,
               min(possible.username) FILTER (WHERE verified) AS account,
               min(possible.class) FILTER (WHERE verified) AS token
        FROM possible
    )
    SELECT CASE WHEN n = 0 THEN 'no-match'
                WHEN v > 1 THEN 'ambiguous-match'
                WHEN n > 1 THEN 'conflicting-allocation'
                WHEN v = 1 THEN 'unique-verified-match'
                ELSE 'incomplete-interval' END,
           CASE WHEN n = 1 AND v = 1 THEN account END,
           CASE WHEN n = 1 AND v = 1 THEN token END, n
    FROM totals
$$;
REVOKE ALL ON FUNCTION lookup_ipv6_delegation(uuid, cidr, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lookup_ipv6_delegation(uuid, cidr, timestamptz) TO isp_report;
GRANT SELECT, INSERT, UPDATE ON ipv6_pd_evidence TO isp_provision;
