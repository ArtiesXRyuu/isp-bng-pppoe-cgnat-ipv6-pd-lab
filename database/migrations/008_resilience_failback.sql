-- Preserve the published migration and its ownership history. Returning to the
-- inventory home NAS compares the authorized destination to the current NAS.
CREATE OR REPLACE FUNCTION resilience_transition(scope uuid, operation_id uuid, stage text,
                                      previous uuid, current_epoch uuid, target_nas text,
                                      accounts text[]) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    account text;
    home subscriber_circuits%ROWTYPE;
    active resilience_owners%ROWTYPE;
    touched integer := 0;
    prerequisite text;
BEGIN
    IF scope IS NULL OR operation_id IS NULL OR current_epoch IS NULL
       OR stage IS NULL OR stage NOT IN ('fence', 'transfer', 'open')
       OR target_nas IS NULL OR target_nas NOT IN ('isp-bng-01', 'isp-bng-02')
       OR accounts IS NULL OR cardinality(accounts) NOT BETWEEN 1 AND 6
       OR cardinality(accounts) <> (SELECT count(DISTINCT item) FROM unnest(accounts) item) THEN
        RAISE EXCEPTION 'invalid ownership transition';
    END IF;
    PERFORM pg_advisory_xact_lock(105057);
    prerequisite := CASE stage WHEN 'transfer' THEN 'fence' WHEN 'open' THEN 'transfer' END;
    -- A phase must cover exactly the circuits and epoch of its predecessor.
    IF prerequisite IS NOT NULL AND (
        SELECT array_agg(username ORDER BY username)
        FROM resilience_transitions
        WHERE operation = operation_id AND phase = prerequisite
          AND instance = scope AND epoch = previous
    ) IS DISTINCT FROM ARRAY(SELECT item FROM unnest(accounts) item ORDER BY item) THEN
        RAISE EXCEPTION 'ownership phase lacks its predecessor';
    END IF;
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
            IF current_epoch IS NOT DISTINCT FROM previous
               OR (active.username IS NULL AND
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
                   JOIN nas_circuits outgoing ON
                     (outgoing.nas_identifier, outgoing.terminal) =
                     (active.nas_identifier, active.terminal)
                   WHERE candidate.nas_identifier = target_nas
                     AND candidate.terminal = home.terminal
                     AND candidate.calling_station = original.calling_station
                     AND candidate.nas_address <> outgoing.nas_address
                     AND (candidate.first_ip > outgoing.last_ip
                          OR candidate.last_ip < outgoing.first_ip)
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
