-- An observation is not an authorization interval. Historical 004 rows acquire no coverage.
ALTER TABLE ipv6_pd_evidence ADD COLUMN route_observed_at timestamptz;
ALTER TABLE ipv6_pd_evidence ADD CONSTRAINT ipv6_pd_route_time CHECK (
    route_observed_at IS NULL OR
    (observed_at <= route_observed_at AND route_observed_at <= activated_at)
);

CREATE TABLE ipv6_pd_coverage (
    segment uuid PRIMARY KEY,
    generation uuid NOT NULL REFERENCES ipv6_pd_evidence(generation),
    starts_at timestamptz NOT NULL,
    stops_at timestamptz NOT NULL,
    grant_until timestamptz NOT NULL,
    CHECK (isfinite(starts_at) AND isfinite(stops_at) AND isfinite(grant_until)),
    CHECK (starts_at < stops_at AND stops_at < grant_until
        AND grant_until <= starts_at + interval '30 seconds')
);
CREATE INDEX ipv6_pd_coverage_generation_idx ON ipv6_pd_coverage(generation, starts_at);

CREATE FUNCTION observe_ipv6_pd(observation jsonb, coverage jsonb DEFAULT NULL)
RETURNS uuid LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    proposed ipv6_pd_evidence;
    prior ipv6_pd_evidence;
    proof ipv6_pd_coverage;
    saved ipv6_pd_coverage;
BEGIN
    proposed := jsonb_populate_record(NULL::ipv6_pd_evidence, observation);
    IF proposed.generation IS NULL OR proposed.retired_at IS NOT NULL
       OR proposed.route_observed_at IS NULL
       OR proposed.source IS DISTINCT FROM 'odhcp6c-and-bng-route'
       OR NOT (isfinite(proposed.observed_at) AND isfinite(proposed.activated_at)
               AND isfinite(proposed.confirmed_until) AND isfinite(proposed.preferred_until)
               AND isfinite(proposed.valid_until)) THEN
        RETURN NULL;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(proposed.generation::text, 0));
    SELECT * INTO prior FROM ipv6_pd_evidence WHERE generation = proposed.generation;
    IF FOUND AND (
        prior.retired_at IS NOT NULL
        OR (to_jsonb(prior) - ARRAY['confirmed_until','preferred_until','valid_until'])
            IS DISTINCT FROM
           (to_jsonb(proposed) - ARRAY['confirmed_until','preferred_until','valid_until'])
        OR proposed.confirmed_until < prior.confirmed_until
        OR (proposed.confirmed_until = prior.confirmed_until AND
            (proposed.preferred_until, proposed.valid_until)
            IS DISTINCT FROM (prior.preferred_until, prior.valid_until))
    ) THEN
        RETURN NULL;
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM radius_dynamic_targets d
        WHERE (d.username, d.class, d.nasidentifier, d.acctsessionid,
               d.calledstationid, d.callingstationid)
            = (proposed.username, proposed.class, proposed.nas, proposed.sid,
               proposed.terminal, proposed.station::text)
    ) THEN
        RETURN NULL;
    END IF;
    INSERT INTO ipv6_pd_evidence SELECT proposed.*
    ON CONFLICT (generation) DO UPDATE SET
        confirmed_until = EXCLUDED.confirmed_until,
        preferred_until = EXCLUDED.preferred_until, valid_until = EXCLUDED.valid_until;

    IF coverage IS NOT NULL THEN
        proof := jsonb_populate_record(NULL::ipv6_pd_coverage, coverage);
        IF proof.generation IS DISTINCT FROM proposed.generation
           OR proof.starts_at < proposed.activated_at
           OR proof.stops_at > proposed.confirmed_until
           OR proof.grant_until > proposed.valid_until THEN
            RAISE EXCEPTION 'IPv6 coverage outside its generation';
        END IF;
        SELECT * INTO saved FROM ipv6_pd_coverage WHERE segment = proof.segment;
        IF FOUND THEN
            IF saved IS DISTINCT FROM proof THEN
                RAISE EXCEPTION 'IPv6 coverage identifier conflict';
            END IF;
        ELSE
            IF proof.starts_at IS DISTINCT FROM prior.confirmed_until
               OR proof.grant_until >= prior.valid_until THEN
                RAISE EXCEPTION 'IPv6 coverage has no previous verified grant';
            END IF;
            INSERT INTO ipv6_pd_coverage SELECT proof.*;
        END IF;
    END IF;
    RETURN proposed.generation;
END
$$;

CREATE FUNCTION retire_ipv6_pd(id uuid, stopped timestamptz)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF stopped IS NULL OR NOT isfinite(stopped) THEN
        RAISE EXCEPTION 'invalid IPv6 retirement timestamp';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(id::text, 0));
    UPDATE ipv6_pd_evidence SET retired_at = GREATEST(observed_at, stopped)
    WHERE generation = id AND retired_at IS NULL;
END
$$;

CREATE FUNCTION lookup_ipv6_delegation(scope uuid, delegated cidr, at_time timestamptz,
                                       uncertainty_seconds integer)
RETURNS TABLE(result text, username text, class text, candidates bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
    WITH event_window AS (
        SELECT at_time - uncertainty_seconds * interval '1 second' AS earliest,
               at_time + uncertainty_seconds * interval '1 second' AS latest
        WHERE isfinite(at_time) AND uncertainty_seconds BETWEEN 0 AND 30
          AND family(delegated) = 6 AND masklen(delegated) = 56
    ), possible AS (
        SELECT p.username, p.class,
               (r.complete AND earliest >= r.observed_start AND latest < r.observed_stop
                AND latest < LEAST(p.retired_at, p.valid_until)
                AND EXISTS (
                    SELECT 1 FROM ipv6_pd_coverage c WHERE c.generation = p.generation
                      AND c.starts_at <= earliest AND latest < c.stops_at
                )) IS TRUE AS verified
        FROM event_window CROSS JOIN ipv6_pd_evidence p
        LEFT JOIN radius_ipv4_intervals r ON (r.class, r.username, r.nasidentifier, r.acctsessionid)
            = (p.class, p.username, p.nas, p.sid)
        WHERE p.instance = scope AND p.prefix = delegated AND latest >= p.observed_at
          AND earliest < LEAST(p.valid_until, p.retired_at)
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

CREATE OR REPLACE FUNCTION lookup_ipv6_delegation(scope uuid, delegated cidr, at_time timestamptz)
RETURNS TABLE(result text, username text, class text, candidates bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
    SELECT * FROM lookup_ipv6_delegation(scope, delegated, at_time, 0)
$$;

REVOKE ALL ON ipv6_pd_evidence, ipv6_pd_coverage FROM isp_provision;
REVOKE ALL ON FUNCTION observe_ipv6_pd(jsonb, jsonb), retire_ipv6_pd(uuid, timestamptz),
    lookup_ipv6_delegation(uuid, cidr, timestamptz, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION observe_ipv6_pd(jsonb, jsonb),
    retire_ipv6_pd(uuid, timestamptz) TO isp_provision;
GRANT EXECUTE ON FUNCTION lookup_ipv6_delegation(uuid, cidr, timestamptz, integer) TO isp_report;
