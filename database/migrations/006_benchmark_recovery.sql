-- Private compare-and-set journal. The writer can execute guarded operations only.
CREATE TABLE benchmark_plan_operations (
    operation uuid PRIMARY KEY,
    username text NOT NULL REFERENCES subscribers(username),
    original text NOT NULL REFERENCES service_profiles(name),
    temporary text NOT NULL REFERENCES service_profiles(name),
    initial_revision uuid NOT NULL,
    applied_revision uuid NOT NULL,
    restored_revision uuid,
    CHECK (original <> temporary)
);

CREATE FUNCTION benchmark_policy(account text)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
    SELECT jsonb_build_object('profile', profile, 'status', status, 'revision', auth_version)
    FROM subscribers WHERE username = account
$$;

CREATE FUNCTION benchmark_transition(
    op uuid, account text, old_plan text, new_plan text, expected uuid, actor_name text,
    restore boolean
) RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    account_row subscribers%ROWTYPE;
    prior benchmark_plan_operations%ROWTYPE;
    old_revision uuid;
    target text;
    action_name text;
BEGIN
    IF op IS NULL OR account IS NULL OR expected IS NULL OR old_plan IS NULL OR new_plan IS NULL
       OR old_plan = new_plan OR restore IS NULL OR actor_name IS NULL THEN
        RAISE EXCEPTION 'invalid benchmark transition';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(account, 105052));
    SELECT * INTO STRICT account_row FROM subscribers WHERE username = account FOR UPDATE;
    IF account_row.status <> 'active' THEN
        RAISE EXCEPTION 'benchmark requires an active account';
    END IF;
    SELECT * INTO prior FROM benchmark_plan_operations WHERE operation = op;
    IF FOUND AND (prior.username, prior.original, prior.temporary, prior.initial_revision)
        IS DISTINCT FROM (account, old_plan, new_plan, expected) THEN
        RAISE EXCEPTION 'benchmark operation identity differs';
    END IF;
    IF restore THEN
        IF prior.operation IS NULL OR prior.restored_revision IS NOT NULL THEN
            IF (account_row.profile, account_row.auth_version)
               IS DISTINCT FROM (old_plan, COALESCE(prior.restored_revision, expected)) THEN
                RAISE EXCEPTION 'subscriber policy changed concurrently';
            END IF;
            RETURN benchmark_policy(account);
        END IF;
        IF (account_row.profile, account_row.auth_version)
           IS DISTINCT FROM (new_plan, prior.applied_revision) THEN
            RAISE EXCEPTION 'subscriber policy changed concurrently';
        END IF;
        target := old_plan;
        action_name := 'benchmark-plan-restore';
    ELSE
        IF prior.operation IS NOT NULL THEN
            IF prior.restored_revision IS NOT NULL OR (account_row.profile, account_row.auth_version)
               IS DISTINCT FROM (new_plan, prior.applied_revision) THEN
                RAISE EXCEPTION 'benchmark operation no longer owns the policy';
            END IF;
            RETURN benchmark_policy(account);
        END IF;
        IF (account_row.profile, account_row.auth_version) IS DISTINCT FROM (old_plan, expected) THEN
            RAISE EXCEPTION 'subscriber policy changed concurrently';
        END IF;
        target := new_plan;
        action_name := 'benchmark-plan-apply';
    END IF;
    old_revision := account_row.auth_version;
    UPDATE subscribers SET profile = target, changed_at = clock_timestamp()
    WHERE username = account RETURNING * INTO account_row;
    IF restore THEN
        UPDATE benchmark_plan_operations SET restored_revision = account_row.auth_version
        WHERE operation = op;
    ELSE
        INSERT INTO benchmark_plan_operations (
            operation, username, original, temporary, initial_revision, applied_revision
        ) VALUES (op, account, old_plan, new_plan, expected, account_row.auth_version);
    END IF;
    INSERT INTO provisioning_events (actor, username, action, before_state, after_state)
    VALUES (
        actor_name, account, action_name,
        jsonb_build_object('operation', op, 'revision', old_revision,
                           'profile', CASE WHEN restore THEN new_plan ELSE old_plan END),
        jsonb_build_object('operation', op, 'revision', account_row.auth_version, 'profile', target)
    );
    RETURN benchmark_policy(account);
END
$$;

REVOKE ALL ON TABLE benchmark_plan_operations FROM PUBLIC;
REVOKE EXECUTE ON FUNCTION benchmark_policy(text),
    benchmark_transition(uuid, text, text, text, uuid, text, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION benchmark_policy(text),
    benchmark_transition(uuid, text, text, text, uuid, text, boolean) TO isp_provision;
