-- Runtime ownership is independent of the inventory home circuit.
CREATE TABLE resilience_owners (
    username text PRIMARY KEY REFERENCES subscriber_circuits(username),
    instance uuid NOT NULL,
    epoch uuid NOT NULL,
    nas_identifier text NOT NULL,
    terminal text NOT NULL,
    enabled boolean NOT NULL,
    UNIQUE (nas_identifier, terminal),
    FOREIGN KEY (nas_identifier, terminal) REFERENCES nas_circuits(nas_identifier, terminal)
);
CREATE TABLE resilience_transitions (
    operation uuid NOT NULL,
    phase text NOT NULL CHECK (phase IN ('fence', 'transfer', 'open')),
    username text NOT NULL REFERENCES subscriber_circuits(username),
    instance uuid NOT NULL,
    prior_epoch uuid,
    epoch uuid NOT NULL,
    nas_identifier text NOT NULL,
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (operation, phase, username)
);
ALTER TABLE radius_admissions ADD COLUMN owner_epoch uuid;

-- The controller calls this routine for the entire circuit set in a single
-- transaction. Every affected account is locked before the first mutation.
CREATE FUNCTION resilience_transition(scope uuid, operation_id uuid, stage text,
                                      previous uuid, current_epoch uuid, target_nas text,
                                      accounts text[]) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    account text;
    home subscriber_circuits%ROWTYPE;
    active resilience_owners%ROWTYPE;
    touched integer := 0;
BEGIN
    IF scope IS NULL OR operation_id IS NULL OR current_epoch IS NULL
       OR stage IS NULL OR stage NOT IN ('fence', 'transfer', 'open')
       OR target_nas IS NULL OR target_nas NOT IN ('isp-bng-01', 'isp-bng-02')
       OR accounts IS NULL OR cardinality(accounts) NOT BETWEEN 1 AND 6
       OR cardinality(accounts) <> (SELECT count(DISTINCT item) FROM unnest(accounts) item) THEN
        RAISE EXCEPTION 'invalid ownership transition';
    END IF;
    PERFORM pg_advisory_xact_lock(105057);
    PERFORM 1 FROM subscribers WHERE username = ANY(accounts) ORDER BY username FOR UPDATE;
    FOR account IN SELECT item FROM unnest(accounts) item ORDER BY item LOOP
        SELECT * INTO home FROM subscriber_circuits WHERE username = account;
        IF NOT FOUND THEN RAISE EXCEPTION 'unknown circuit'; END IF;
        IF EXISTS (
            SELECT 1 FROM resilience_transitions
            WHERE operation = operation_id AND phase = stage AND username = account
              AND instance = scope AND prior_epoch IS NOT DISTINCT FROM previous
              AND epoch = current_epoch AND nas_identifier = target_nas
        ) THEN
            touched := touched + 1;
            CONTINUE;
        END IF;
        SELECT * INTO active FROM resilience_owners WHERE username = account;
        IF stage = 'fence' THEN
            IF (active.username IS NULL AND
                (previous IS NOT NULL OR home.nas_identifier <> target_nas))
               OR (active.username IS NOT NULL AND
                   (active.instance <> scope OR active.epoch IS DISTINCT FROM previous
                    OR active.nas_identifier <> target_nas OR NOT active.enabled)) THEN
                RAISE EXCEPTION 'stale owner fence';
            END IF;
            INSERT INTO resilience_owners VALUES (account, scope, current_epoch, target_nas,
                                                  home.terminal, false)
            ON CONFLICT (username) DO UPDATE SET epoch = EXCLUDED.epoch, enabled = false;
        ELSIF active.username IS NULL OR active.instance <> scope
              OR active.epoch IS DISTINCT FROM previous OR active.enabled THEN
            RAISE EXCEPTION 'unfenced, missing or stale ownership';
        ELSIF stage = 'transfer' THEN
            IF target_nas = active.nas_identifier OR current_epoch = previous
               OR NOT EXISTS (
                   SELECT 1 FROM nas_circuits candidate
                   JOIN nas_circuits original ON
                     (original.nas_identifier, original.terminal) =
                     (home.nas_identifier, home.terminal)
                   WHERE candidate.nas_identifier = target_nas
                     AND candidate.terminal = home.terminal
                     AND candidate.calling_station = original.calling_station
                     AND candidate.nas_address <> original.nas_address
               ) THEN
                RAISE EXCEPTION 'alternate circuit differs from the approved assignment';
            END IF;
            UPDATE resilience_owners SET epoch = current_epoch, nas_identifier = target_nas
            WHERE username = account;
        ELSE
            IF active.nas_identifier <> target_nas OR current_epoch <> previous THEN
                RAISE EXCEPTION 'open requires current transferred owner';
            END IF;
            UPDATE resilience_owners SET enabled = true WHERE username = account;
        END IF;
        IF stage <> 'open' THEN
            UPDATE subscribers SET auth_version = gen_random_uuid() WHERE username = account;
        END IF;
        INSERT INTO resilience_transitions(operation, phase, username, instance, prior_epoch,
                                           epoch, nas_identifier)
        VALUES (operation_id, stage, account, scope, previous, current_epoch, target_nas);
        touched := touched + 1;
    END LOOP;
    RETURN touched;
END
$$;

ALTER FUNCTION radius_policy(text, inet, text, inet, text, macaddr) RENAME TO radius_home_policy;
CREATE FUNCTION radius_policy(account text, source inet, nas text, declared inet,
                              terminal_name text, station macaddr)
RETURNS TABLE(version uuid, profile text, rate text, pool_first inet, pool_last inet)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
    SELECT p.* FROM radius_home_policy(account, source, nas, declared, terminal_name, station) p
    WHERE NOT EXISTS (SELECT 1 FROM resilience_owners WHERE username = account)
    UNION ALL
    SELECT s.auth_version, s.profile, p.download_kbps || '/' || p.upload_kbps, c.first_ip, c.last_ip
    FROM resilience_owners o JOIN subscribers s USING (username)
    JOIN service_profiles p ON p.name = s.profile
    JOIN nas_circuits c USING (nas_identifier, terminal)
    WHERE o.username = account AND o.enabled AND s.status = 'active'
      AND c.nas_address = source AND c.nas_address = declared AND c.nas_identifier = nas
      AND c.terminal = terminal_name AND c.calling_station = station
$$;

CREATE OR REPLACE FUNCTION radius_authorized(account text, source inet, nas text, declared inet,
                                            terminal_name text, station macaddr)
RETURNS TABLE(username text, profile text, rate text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
    SELECT account, p.profile, p.rate
    FROM radius_policy(account, source, nas, declared, terminal_name, station) p
$$;

ALTER FUNCTION radius_admit_checked(text, inet, text, inet, text, macaddr, text, text, boolean)
    RENAME TO radius_admit_validated;
CREATE FUNCTION radius_admit_checked(account text, source inet, nas text, declared inet,
                                     terminal_name text, station macaddr, sid text,
                                     expected text, diagnostic boolean DEFAULT false)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    owner resilience_owners%ROWTYPE;
    result text;
BEGIN
    PERFORM 1 FROM subscribers WHERE username = account FOR UPDATE;
    SELECT * INTO owner FROM resilience_owners WHERE username = account;
    IF FOUND AND (
        NOT owner.enabled OR owner.nas_identifier IS DISTINCT FROM nas
        OR (NOT diagnostic AND EXISTS (
            SELECT 1 FROM radius_admissions a LEFT JOIN radacct r ON r.acctuniqueid = a.token
            WHERE a.username = account AND a.owner_epoch = owner.epoch
              AND a.session_id IS DISTINCT FROM sid AND r.acctstoptime IS NULL
              AND (r.acctuniqueid IS NOT NULL OR
                   a.accepted_at >= clock_timestamp() - interval '30 seconds')
        ))
    ) THEN RETURN NULL; END IF;
    result := radius_admit_validated(account, source, nas, declared, terminal_name, station,
                                     sid, expected, diagnostic);
    IF owner.username IS NOT NULL AND result IS NOT NULL AND NOT diagnostic THEN
        UPDATE radius_admissions SET owner_epoch = owner.epoch
        WHERE token = split_part(result, ':', 1) AND username = account AND owner_epoch IS NULL;
        IF NOT FOUND AND NOT EXISTS (
            SELECT 1 FROM radius_admissions WHERE token = split_part(result, ':', 1)
            AND username = account AND owner_epoch = owner.epoch
        ) THEN RETURN NULL; END IF;
    END IF;
    RETURN result;
END
$$;

ALTER FUNCTION radius_account(text, text, text, inet, text, text, macaddr, text, inet,
    timestamptz, bigint, numeric, numeric, text, text) RENAME TO radius_account_observed;
CREATE FUNCTION radius_account(event_kind text, token_arg text, account text,
    source inet, nas text, terminal_name text, station macaddr, sid text, assigned inet,
    event_at timestamptz, duration bigint, octets_in numeric, octets_out numeric,
    cause text, port text)
RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    PERFORM 1 FROM subscribers WHERE username = account FOR UPDATE;
    IF event_kind <> 'Stop' AND EXISTS (
        SELECT 1 FROM resilience_owners o WHERE o.username = account AND (
          NOT o.enabled OR NOT EXISTS (
            SELECT 1 FROM radius_admissions a WHERE a.token = token_arg AND a.username = account
            AND a.owner_epoch = o.epoch AND a.nas_identifier = o.nas_identifier
          )
        )
    ) THEN RETURN 0; END IF;
    RETURN radius_account_observed(event_kind, token_arg, account, source, nas, terminal_name,
           station, sid, assigned, event_at, duration, octets_in, octets_out, cause, port);
END
$$;

ALTER VIEW radius_dynamic_targets RENAME TO radius_accounting_targets;
CREATE VIEW radius_dynamic_targets AS
SELECT t.* FROM radius_accounting_targets t JOIN radius_admissions a ON a.token = t.class
LEFT JOIN resilience_owners o ON o.username = t.username
WHERE o.username IS NULL OR (o.enabled AND o.epoch = a.owner_epoch AND o.nas_identifier = t.nasidentifier);

REVOKE SELECT ON radius_accounting_targets FROM isp_report, isp_provision;
GRANT SELECT ON radius_dynamic_targets TO isp_report, isp_provision;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION radius_home_policy(text, inet, text, inet, text, macaddr),
    radius_admit_validated(text, inet, text, inet, text, macaddr, text, text, boolean),
    radius_account_observed(text, text, text, inet, text, text, macaddr, text, inet,
    timestamptz, bigint, numeric, numeric, text, text) FROM isp_radius;
GRANT EXECUTE ON FUNCTION radius_policy(text, inet, text, inet, text, macaddr),
    radius_admit_checked(text, inet, text, inet, text, macaddr, text, text, boolean),
    radius_account(text, text, text, inet, text, text, macaddr, text, inet,
    timestamptz, bigint, numeric, numeric, text, text) TO isp_radius;
REVOKE EXECUTE ON FUNCTION resilience_transition(uuid, uuid, text, uuid, uuid, text, text[])
FROM isp_provision, isp_radius, isp_report;
