-- Validate current ownership before treating a historical transition as a retry.
ALTER FUNCTION resilience_transition(uuid, uuid, text, uuid, uuid, text, text[])
    RENAME TO resilience_transition_apply;

CREATE FUNCTION resilience_transition(scope uuid, operation_id uuid, stage text,
    previous uuid, current_epoch uuid, target_nas text, accounts text[]) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    cohort text[];
    historical text[];
BEGIN
    IF scope IS NULL OR operation_id IS NULL OR current_epoch IS NULL
       OR stage IS NULL OR stage NOT IN ('fence', 'transfer', 'open')
       OR target_nas IS NULL OR target_nas NOT IN ('isp-bng-01', 'isp-bng-02')
       OR accounts IS NULL OR cardinality(accounts) NOT BETWEEN 1 AND 6
       OR cardinality(accounts) <> (SELECT count(DISTINCT item) FROM unnest(accounts) item) THEN
        RAISE EXCEPTION 'invalid ownership transition';
    END IF;
    cohort := ARRAY(SELECT item FROM unnest(accounts) item ORDER BY item);
    PERFORM pg_advisory_xact_lock(105057);
    PERFORM 1 FROM subscribers WHERE username = ANY(accounts) ORDER BY username FOR UPDATE;
    IF EXISTS (SELECT 1 FROM resilience_transitions t
               WHERE t.operation = operation_id AND t.instance <> scope) OR EXISTS (
        SELECT 1 FROM resilience_transitions t
        WHERE t.epoch = current_epoch AND t.operation <> operation_id
    ) THEN RAISE EXCEPTION 'operation or epoch already belongs to another transition'; END IF;

    SELECT array_agg(t.username ORDER BY t.username) INTO historical
    FROM resilience_transitions t WHERE t.operation = operation_id AND t.phase = stage;
    IF historical IS NOT NULL THEN
        IF historical IS DISTINCT FROM cohort OR EXISTS (
            SELECT 1 FROM resilience_transitions t
            JOIN subscriber_circuits circuit USING (username)
            LEFT JOIN resilience_owners o USING (username)
            WHERE t.operation = operation_id AND t.phase = stage
              AND (t.prior_epoch IS DISTINCT FROM previous OR t.epoch <> current_epoch
                   OR t.nas_identifier <> target_nas
                   OR o.instance IS DISTINCT FROM scope OR o.epoch IS DISTINCT FROM current_epoch
                   OR o.nas_identifier IS DISTINCT FROM target_nas
                   OR o.terminal IS DISTINCT FROM circuit.terminal
                   OR o.enabled IS DISTINCT FROM (stage = 'open'))
        ) THEN RAISE EXCEPTION 'historical transition no longer matches current ownership'; END IF;
        RETURN cardinality(cohort);
    END IF;
    RETURN resilience_transition_apply(scope, operation_id, stage, previous, current_epoch,
                                       target_nas, cohort);
END
$$;

-- The four-way terminal check, authenticated snapshot and epoch assignment
-- remain in the published implementation. Time alone cannot retire an
-- unresolved reservation for a different PPP session within the active epoch.
ALTER FUNCTION radius_admit_checked(text, inet, text, inet, text, macaddr, text, text, boolean)
    RENAME TO radius_admit_epoch;
CREATE FUNCTION radius_admit_checked(account text, source inet, nas text, declared inet,
                                     terminal_name text, station macaddr, sid text,
                                     expected text, diagnostic boolean DEFAULT false)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    active resilience_owners%ROWTYPE;
    reservation radius_admissions%ROWTYPE;
    policy record;
BEGIN
    PERFORM 1 FROM subscribers WHERE username = account FOR UPDATE;
    SELECT * INTO active FROM resilience_owners WHERE username = account;
    IF active.username IS NOT NULL AND NOT diagnostic THEN
        IF NOT active.enabled OR active.nas_identifier IS DISTINCT FROM nas OR EXISTS (
            SELECT 1 FROM radius_admissions a LEFT JOIN radacct r ON r.acctuniqueid = a.token
            WHERE a.username = account AND (
                (a.owner_epoch = active.epoch AND a.session_id IS DISTINCT FROM sid
                 AND r.acctstoptime IS NULL)
                OR (a.nas_identifier = nas AND a.session_id = sid
                    AND a.owner_epoch IS DISTINCT FROM active.epoch)
            )
        ) THEN RETURN NULL; END IF;

        SELECT * INTO reservation FROM radius_admissions a
        WHERE a.username = account AND a.owner_epoch = active.epoch
          AND a.nas_identifier = nas AND a.session_id = sid
        ORDER BY a.accepted_at DESC, a.token DESC LIMIT 1;
        IF FOUND THEN
            -- A recent authenticated retransmission can get only its original
            -- Class. An elapsed duplicate window can never issue a new token.
            SELECT * INTO policy FROM radius_policy(account, source, nas, declared,
                                                   terminal_name, station);
            IF FOUND AND (policy.version || ':' || policy.rate) = expected
               AND reservation.auth_version = policy.version AND reservation.rate = policy.rate
               AND reservation.nas_address = source AND reservation.terminal = terminal_name
               AND reservation.station = station
               AND reservation.accepted_at >= clock_timestamp() - interval '30 seconds'
               AND NOT EXISTS (SELECT 1 FROM radacct WHERE acctuniqueid = reservation.token) THEN
                RETURN reservation.token || ':' || reservation.rate;
            END IF;
            RETURN NULL;
        END IF;
    END IF;
    RETURN radius_admit_epoch(account, source, nas, declared, terminal_name, station,
                              sid, expected, diagnostic);
END
$$;

REVOKE EXECUTE ON FUNCTION resilience_transition(uuid, uuid, text, uuid, uuid, text, text[])
    FROM PUBLIC, isp_provision, isp_radius, isp_report;
REVOKE EXECUTE ON FUNCTION resilience_transition_apply(uuid, uuid, text, uuid, uuid, text, text[])
    FROM PUBLIC, isp_provision, isp_radius, isp_report;
REVOKE EXECUTE ON FUNCTION radius_admit_epoch(text, inet, text, inet, text, macaddr, text, text, boolean)
    FROM PUBLIC, isp_radius, isp_provision, isp_report;
REVOKE EXECUTE ON FUNCTION radius_admit_checked(text, inet, text, inet, text, macaddr, text, text, boolean)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION radius_admit_checked(text, inet, text, inet, text, macaddr, text, text, boolean)
    TO isp_radius;
