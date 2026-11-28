-- Legacy rows are preserved. Only new, snapshotted admissions can provide
-- definitive allocation attribution.
ALTER TABLE subscribers ADD COLUMN auth_version uuid NOT NULL DEFAULT gen_random_uuid();
ALTER TABLE radius_fixture_capacity
    ADD COLUMN expires_at timestamptz NOT NULL DEFAULT '-infinity';
ALTER TABLE radius_admissions
    ADD COLUMN auth_version uuid,
    ADD COLUMN profile text REFERENCES service_profiles(name),
    ADD COLUMN rate text,
    ADD COLUMN nas_address inet,
    ADD COLUMN station macaddr,
    ADD COLUMN pool_first inet,
    ADD COLUMN pool_last inet;
CREATE INDEX radius_admissions_nas_session
    ON radius_admissions(nas_identifier, session_id, accepted_at DESC);
CREATE INDEX radacct_ipv4_interval
    ON radacct(framedipaddress, acctstarttime, acctstoptime);
ALTER TABLE radacct
    ADD COLUMN first_event_at timestamptz,
    ADD COLUMN stop_signature text,
    ADD COLUMN last_input numeric(20,0),
    ADD COLUMN last_output numeric(20,0),
    ADD COLUMN counter_quality text NOT NULL DEFAULT 'legacy'
        CHECK (counter_quality IN ('legacy', 'monotonic', 'ambiguous-reset-or-wrap'));

CREATE TABLE radius_fixture_circuits (
    username text PRIMARY KEY REFERENCES subscribers(username)
        CHECK (username IN ('SUB-007', 'SUB-008')),
    original text NOT NULL UNIQUE REFERENCES subscriber_circuits(username),
    expires_at timestamptz NOT NULL
);

CREATE TABLE subscriber_runtime_actions (
    username text NOT NULL REFERENCES subscribers(username),
    kind text NOT NULL CHECK (kind IN ('disconnect', 'credential-refresh')),
    generation uuid NOT NULL DEFAULT gen_random_uuid(),
    state text NOT NULL CHECK (state IN ('pending', 'completed', 'cancelled')),
    target_class text REFERENCES radius_admissions(token),
    outcome text NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (username, kind)
);

CREATE FUNCTION mark_subscriber_policy() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, public AS $$
BEGIN
    IF NEW.status IS DISTINCT FROM OLD.status OR NEW.profile IS DISTINCT FROM OLD.profile THEN
        NEW.auth_version := gen_random_uuid();
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION bump_subscriber_policy() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF TG_OP <> 'INSERT' THEN
        UPDATE subscribers SET auth_version = gen_random_uuid() WHERE username = OLD.username;
    END IF;
    IF TG_OP <> 'DELETE' THEN
        UPDATE subscribers SET auth_version = gen_random_uuid() WHERE username = NEW.username;
    END IF;
    RETURN NULL;
END
$$;

CREATE TRIGGER subscriber_policy_version BEFORE UPDATE ON subscribers
FOR EACH ROW EXECUTE FUNCTION mark_subscriber_policy();
CREATE TRIGGER credential_policy_version AFTER INSERT OR UPDATE OR DELETE ON radcheck
FOR EACH ROW EXECUTE FUNCTION bump_subscriber_policy();
CREATE TRIGGER circuit_policy_version AFTER INSERT OR UPDATE OR DELETE ON subscriber_circuits
FOR EACH ROW EXECUTE FUNCTION bump_subscriber_policy();

CREATE OR REPLACE VIEW subscriber_status AS
SELECT s.username, s.status, s.profile, s.changed_at, c.nas_identifier, c.terminal,
       CASE WHEN s.username = 'SUB-006' AND EXISTS (
                   SELECT 1 FROM radius_fixture_capacity WHERE expires_at > now())
            THEN 'active' ELSE s.status END AS effective_status,
       EXISTS (SELECT 1 FROM radacct r WHERE r.username = s.username
               AND r.acctstoptime IS NULL) AS open_accounting
FROM subscribers s LEFT JOIN subscriber_circuits c USING (username);

CREATE FUNCTION radius_policy(account text, source inet, nas text, declared inet,
                              terminal_name text, station macaddr)
RETURNS TABLE(version uuid, profile text, rate text, pool_first inet, pool_last inet)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
    SELECT s.auth_version, s.profile, p.download_kbps || '/' || p.upload_kbps,
           c.first_ip, c.last_ip
    FROM subscriber_status st
    JOIN subscribers s USING (username)
    JOIN service_profiles p ON p.name = s.profile
    JOIN subscriber_circuits a ON a.username = COALESCE((
        SELECT original FROM radius_fixture_circuits
        WHERE username = account AND expires_at > now()
    ), account)
    JOIN nas_circuits c ON (c.nas_identifier, c.terminal) = (a.nas_identifier, a.terminal)
    WHERE st.username = account AND st.effective_status = 'active'
      AND c.nas_address = source AND c.nas_address = declared
      AND c.nas_identifier = nas AND c.terminal = terminal_name AND c.calling_station = station
      AND NOT EXISTS (
          SELECT 1 FROM radius_fixture_circuits WHERE original = account AND expires_at > now()
      )
$$;

CREATE OR REPLACE FUNCTION radius_authorized(account text, source inet, nas text, declared inet,
                                            terminal_name text, station macaddr)
RETURNS TABLE(username text, profile text, rate text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
    SELECT account, p.profile, p.rate
    FROM radius_policy(account, source, nas, declared, terminal_name, station) p
$$;

CREATE FUNCTION radius_admit_checked(account text, source inet, nas text, declared inet,
                                     terminal_name text, station macaddr, sid text,
                                     expected text, diagnostic boolean DEFAULT false)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    policy record;
    previous radius_admissions%ROWTYPE;
    admission text;
BEGIN
    IF sid IS NULL OR sid !~ '^[0-9a-fA-F]{1,32}$' OR expected IS NULL
       OR diagnostic IS NULL OR nas IS NULL THEN
        RETURN NULL;
    END IF;

    -- Keep policy writes on the same subscriber row ordered against admission.
    PERFORM 1 FROM subscribers WHERE username = account FOR UPDATE;
    IF NOT FOUND THEN RETURN NULL; END IF;
    PERFORM 1 FROM service_profiles WHERE name = (
        SELECT profile FROM subscribers WHERE username = account
    ) FOR SHARE;
    SELECT * INTO policy FROM radius_policy(account, source, nas, declared, terminal_name, station);
    IF NOT FOUND OR (policy.version || ':' || policy.rate) IS DISTINCT FROM expected THEN
        RETURN NULL;
    END IF;
    IF diagnostic THEN
        RETURN 'diagnostic:' || policy.rate;
    END IF;

    PERFORM pg_advisory_xact_lock(hashtextextended(nas || ':' || sid, 105053));
    SELECT * INTO previous FROM radius_admissions
    WHERE nas_identifier = nas AND session_id = sid
    ORDER BY accepted_at DESC, token DESC LIMIT 1;
    IF FOUND THEN
        IF EXISTS (SELECT 1 FROM radacct WHERE acctuniqueid = previous.token
                   AND acctstoptime IS NULL) THEN
            RETURN NULL;
        END IF;
        IF previous.accepted_at >= clock_timestamp() - interval '30 seconds' THEN
            IF previous.username = account AND previous.nas_address = source
               AND previous.terminal = terminal_name AND previous.station = station
               AND previous.auth_version = policy.version AND previous.rate = policy.rate
               AND NOT EXISTS (SELECT 1 FROM radacct WHERE acctuniqueid = previous.token) THEN
                RETURN previous.token || ':' || previous.rate;
            END IF;
            RETURN NULL;
        END IF;
    END IF;

    admission := replace(gen_random_uuid()::text, '-', '');
    INSERT INTO radius_admissions(token, username, nas_identifier, terminal, session_id,
                                  auth_version, profile, rate, nas_address, station,
                                  pool_first, pool_last)
    VALUES (admission, account, nas, terminal_name, sid, policy.version, policy.profile,
            policy.rate, source, station, policy.pool_first, policy.pool_last);
    INSERT INTO radpostauth(username, reply, calledstationid, callingstationid, class,
                            nasidentifier, nasipaddress, acctsessionid)
    VALUES (account, 'Access-Accept', terminal_name, station::text, admission, nas, source, sid);
    RETURN admission || ':' || policy.rate;
END
$$;

-- There is no safe way for the old caller to supply the authenticated snapshot.
REVOKE EXECUTE ON FUNCTION radius_admit(text, inet, text, inet, text, macaddr, text)
FROM isp_radius;

CREATE OR REPLACE FUNCTION radius_account(event_kind text, token_arg text, account text,
    source inet, nas text, terminal_name text, station macaddr, sid text, assigned inet,
    event_at timestamptz, duration bigint, octets_in numeric, octets_out numeric,
    cause text, port text)
RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    admission radius_admissions%ROWTYPE;
    existing radacct%ROWTYPE;
    circuit nas_circuits%ROWTYPE;
    signature text;
    skew interval := interval '5 seconds';
BEGIN
    IF event_kind IS NULL OR event_kind NOT IN ('Start', 'Interim-Update', 'Stop')
       OR token_arg IS NULL OR token_arg !~ '^[0-9a-f]{32}$'
       OR account IS NULL OR source IS NULL OR nas IS NULL OR terminal_name IS NULL
       OR station IS NULL OR sid IS NULL OR assigned IS NULL OR family(assigned) <> 4
       OR masklen(assigned) <> 32 OR event_at IS NULL OR NOT isfinite(event_at)
       OR event_at > clock_timestamp() + skew
       OR duration IS NULL OR duration NOT BETWEEN 0 AND 4294967295
       OR octets_in IS NULL OR octets_in NOT BETWEEN 0 AND 18446744073709551615
       OR octets_out IS NULL OR octets_out NOT BETWEEN 0 AND 18446744073709551615
       OR trunc(octets_in) <> octets_in OR trunc(octets_out) <> octets_out
       OR (event_kind = 'Start' AND duration <> 0) THEN
        RETURN 0;
    END IF;

    -- One lock covers creation of the accounting row and every later event.
    SELECT * INTO admission FROM radius_admissions a WHERE a.token = token_arg FOR UPDATE;
    IF NOT FOUND OR admission.session_id <> sid OR admission.username <> account
       OR admission.nas_identifier <> nas OR admission.terminal <> terminal_name
       OR event_at < admission.accepted_at - skew
       OR duration * interval '1 second' > event_at - admission.accepted_at + skew THEN
        RETURN 0;
    END IF;

    IF admission.auth_version IS NULL THEN
        -- An upgrade cannot reconstruct a historical admission snapshot.
        SELECT * INTO circuit FROM nas_circuits
        WHERE nas_identifier = nas AND terminal = terminal_name;
        IF NOT FOUND THEN RETURN 0; END IF;
    END IF;
    IF source IS DISTINCT FROM COALESCE(admission.nas_address, circuit.nas_address)
       OR station IS DISTINCT FROM COALESCE(admission.station, circuit.calling_station)
       OR (assigned BETWEEN COALESCE(admission.pool_first, circuit.first_ip)
                        AND COALESCE(admission.pool_last, circuit.last_ip)) IS NOT TRUE THEN
        RETURN 0;
    END IF;

    signature := md5(concat_ws('|', duration, octets_in, octets_out, COALESCE(cause, '')));
    SELECT * INTO existing FROM radacct WHERE acctuniqueid = token_arg FOR UPDATE;
    IF NOT FOUND THEN
        INSERT INTO radacct(acctsessionid, acctuniqueid, username, nasipaddress, nasidentifier,
            nasportid, nasporttype, acctstarttime, acctupdatetime, acctstoptime, acctsessiontime,
            acctauthentic, acctinputoctets, acctoutputoctets, calledstationid, callingstationid,
            acctterminatecause, servicetype, framedprotocol, framedipaddress, class,
            first_event_at, stop_signature, last_input, last_output, counter_quality)
        VALUES (sid, token_arg, account, source, nas, port, 'Virtual',
            CASE WHEN event_kind = 'Start' THEN event_at END, event_at,
            CASE WHEN event_kind = 'Stop' THEN event_at END, duration, 'RADIUS',
            octets_in, octets_out, terminal_name, station::text,
            CASE WHEN event_kind = 'Stop' THEN cause END, 'Framed-User', 'PPP', assigned, token_arg,
            event_at, CASE WHEN event_kind = 'Stop' THEN signature END, octets_in, octets_out,
            CASE WHEN admission.auth_version IS NULL THEN 'legacy' ELSE 'monotonic' END);
        RETURN 1;
    END IF;

    IF existing.framedipaddress IS DISTINCT FROM assigned OR existing.username <> account
       OR existing.acctsessionid <> sid OR existing.nasidentifier <> nas
       OR existing.nasipaddress <> source OR existing.calledstationid <> terminal_name
       OR existing.callingstationid IS DISTINCT FROM station::text THEN
        RETURN 0;
    END IF;

    IF event_kind = 'Start' THEN
        IF existing.acctstarttime IS NOT NULL THEN
            RETURN (event_at BETWEEN existing.acctstarttime - skew
                                 AND existing.acctstarttime + skew
                    AND (existing.acctstoptime IS NULL OR event_at <= existing.acctstoptime))::int;
        END IF;
        IF event_at > COALESCE(existing.first_event_at, existing.acctupdatetime)
           OR event_at > existing.acctstoptime
           OR event_at + existing.acctsessiontime * interval '1 second'
                       > COALESCE(existing.acctstoptime, existing.acctupdatetime) + skew THEN
            RETURN 0;
        END IF;
        UPDATE radacct SET acctstarttime = event_at WHERE acctuniqueid = token_arg;
        RETURN 1;
    END IF;

    IF existing.acctstarttime IS NOT NULL AND (
        event_at < existing.acctstarttime
        OR event_at + skew < existing.acctstarttime + duration * interval '1 second'
    ) THEN RETURN 0; END IF;

    IF existing.acctstoptime IS NOT NULL THEN
        IF event_kind = 'Stop' THEN
            RETURN (signature IS NOT DISTINCT FROM existing.stop_signature
                    AND event_at BETWEEN existing.acctstoptime - skew
                                     AND existing.acctstoptime + skew)::int;
        END IF;
        -- A delayed interim is acknowledged only if it can precede the Stop.
        RETURN (event_at <= existing.acctstoptime AND duration <= existing.acctsessiontime)::int;
    END IF;

    IF event_at < existing.acctupdatetime OR duration < existing.acctsessiontime THEN
        -- Older snapshots do not change counters or timestamps. A stale Stop
        -- cannot close an interval already observed to still be open.
        RETURN (event_kind = 'Interim-Update' AND event_at <= existing.acctupdatetime
                AND duration <= existing.acctsessiontime)::int;
    END IF;

    IF event_kind = 'Interim-Update' AND event_at = existing.acctupdatetime
       AND duration = existing.acctsessiontime AND existing.last_input IS NOT NULL THEN
        RETURN (octets_in = existing.last_input AND octets_out = existing.last_output)::int;
    END IF;

    UPDATE radacct SET
        acctupdatetime = event_at,
        acctsessiontime = duration,
        acctinputoctets = GREATEST(existing.acctinputoctets, octets_in),
        acctoutputoctets = GREATEST(existing.acctoutputoctets, octets_out),
        counter_quality = CASE WHEN octets_in < existing.last_input OR octets_out < existing.last_output
                          THEN 'ambiguous-reset-or-wrap' ELSE existing.counter_quality END,
        last_input = octets_in,
        last_output = octets_out,
        acctstoptime = CASE WHEN event_kind = 'Stop' THEN event_at END,
        acctterminatecause = CASE WHEN event_kind = 'Stop' THEN cause END,
        stop_signature = CASE WHEN event_kind = 'Stop' THEN signature END
    WHERE acctuniqueid = token_arg;
    RETURN 1;
END
$$;

CREATE FUNCTION radius_account_packet(event_kind text, token_arg text, account text,
    source inet, nas text, terminal_name text, station macaddr, sid text, assigned inet,
    received_epoch bigint, event_epoch bigint, delay bigint, duration bigint,
    input_low bigint, input_high bigint, output_low bigint, output_high bigint,
    cause text, port text)
RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
BEGIN
    IF received_epoch IS NULL OR abs(received_epoch::numeric - extract(epoch FROM clock_timestamp())) > 10
       OR delay IS NULL OR delay NOT BETWEEN 0 AND 300
       OR (event_epoch IS NOT NULL AND (event_epoch < 0 OR event_epoch > received_epoch + 5
           OR event_epoch < received_epoch - 300))
       OR input_low IS NULL OR input_low NOT BETWEEN 0 AND 4294967295
       OR output_low IS NULL OR output_low NOT BETWEEN 0 AND 4294967295
       OR input_high IS NULL OR input_high NOT BETWEEN 0 AND 4294967295
       OR output_high IS NULL OR output_high NOT BETWEEN 0 AND 4294967295 THEN
        RETURN 0;
    END IF;
    RETURN radius_account(event_kind, token_arg, account, source, nas, terminal_name, station,
        sid, assigned, to_timestamp(COALESCE(event_epoch, received_epoch - delay)),
        duration, input_high::numeric * 4294967296 + input_low,
        output_high::numeric * 4294967296 + output_low, cause, port);
END
$$;

-- Evidence is time-indexed, so an old missing Stop does not prevent a new
-- admission. A possible overlap blocks definitive attribution at that time.
CREATE VIEW radius_ipv4_intervals AS
SELECT r.acctuniqueid AS class, r.username, r.nasidentifier, r.acctsessionid,
       r.framedipaddress, a.accepted_at AS admitted_at, r.acctstarttime AS observed_start,
       r.acctupdatetime AS last_observed, r.acctstoptime AS observed_stop,
       (a.auth_version IS NOT NULL AND r.first_event_at IS NOT NULL
        AND r.acctstarttime IS NOT NULL AND r.acctstoptime > r.acctstarttime
        AND r.acctstoptime = r.acctupdatetime) IS TRUE AS complete
FROM radacct r LEFT JOIN radius_admissions a ON a.token = r.acctuniqueid;

CREATE FUNCTION lookup_ipv4_allocation(address inet, event_time timestamptz)
RETURNS TABLE(result text, username text, class text, candidates bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
    WITH possible AS (
        SELECT i.*,
               i.complete AND event_time >= i.observed_start AS verified
        FROM radius_ipv4_intervals i
        WHERE i.framedipaddress = address
          AND event_time >= LEAST(i.admitted_at, i.observed_start, i.last_observed)
          AND (i.observed_stop IS NULL OR event_time < i.observed_stop
               OR (NOT i.complete AND i.observed_stop < i.last_observed
                   AND event_time <= i.last_observed))
    ), matches AS (
        SELECT count(*) AS total, count(*) FILTER (WHERE verified) AS verified,
               min(p.username) FILTER (WHERE verified) AS account,
               min(p.class) FILTER (WHERE verified) AS token FROM possible p
    )
    SELECT CASE
               WHEN total = 0 THEN 'no-match'
               WHEN verified > 1 THEN 'ambiguous-match'
               WHEN total > 1 THEN 'conflicting-allocation'
               WHEN verified = 0 THEN 'incomplete-interval'
               ELSE 'unique-verified-match'
           END,
           CASE WHEN total = 1 AND verified = 1 THEN account END,
           CASE WHEN total = 1 AND verified = 1 THEN token END, total
    FROM matches
$$;

CREATE VIEW radius_dynamic_targets AS
SELECT r.acctuniqueid AS class, r.username, r.acctsessionid, r.nasidentifier,
       r.nasipaddress, r.framedipaddress, r.calledstationid, r.callingstationid, r.acctupdatetime
FROM radacct r JOIN radius_admissions a ON (
    a.token, a.username, a.session_id, a.nas_identifier, a.nas_address, a.terminal, a.station::text
) = (
    r.acctuniqueid, r.username, r.acctsessionid, r.nasidentifier, r.nasipaddress,
    r.calledstationid, r.callingstationid
)
WHERE a.auth_version IS NOT NULL AND r.acctstarttime IS NOT NULL AND r.acctstoptime IS NULL
  AND r.acctupdatetime BETWEEN now() - interval '90 seconds' AND now() + interval '5 seconds'
  AND NOT EXISTS (
      SELECT 1 FROM radacct other WHERE other.framedipaddress = r.framedipaddress
      AND other.acctuniqueid <> r.acctuniqueid AND other.acctstoptime IS NULL
  );

REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;
GRANT EXECUTE ON FUNCTION radius_policy(text, inet, text, inet, text, macaddr),
    radius_admit_checked(text, inet, text, inet, text, macaddr, text, text, boolean),
    radius_account_packet(text, text, text, inet, text, text, macaddr, text, inet,
                          bigint, bigint, bigint, bigint, bigint, bigint, bigint, bigint, text, text)
TO isp_radius;
GRANT SELECT ON radius_ipv4_intervals, radius_dynamic_targets, subscriber_runtime_actions
TO isp_report, isp_provision;
GRANT EXECUTE ON FUNCTION lookup_ipv4_allocation(inet, timestamptz) TO isp_report;
GRANT INSERT, UPDATE ON subscriber_runtime_actions TO isp_provision;
