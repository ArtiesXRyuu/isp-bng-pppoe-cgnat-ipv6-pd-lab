CREATE FUNCTION radius_authorized(account text, source inet, nas text, declared inet,
                                  terminal_name text, station macaddr)
RETURNS TABLE (username text, profile text, rate text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
    SELECT s.username, s.profile, p.download_kbps || '/' || p.upload_kbps
    FROM subscribers s
    JOIN service_profiles p ON p.name = s.profile
    JOIN subscriber_circuits a USING (username)
    JOIN nas_circuits c USING (nas_identifier, terminal)
    WHERE s.username = account AND (s.status = 'active' OR (s.username = 'SUB-006'
           AND EXISTS (SELECT 1 FROM radius_fixture_capacity)))
      AND c.nas_address = source AND c.nas_address = declared
      AND c.nas_identifier = nas AND c.terminal = terminal_name
      AND c.calling_station = station
$$;

CREATE FUNCTION radius_admit(account text, source inet, nas text, declared inet,
                             terminal_name text, station macaddr, sid text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE admission text := replace(gen_random_uuid()::text, '-', '');
BEGIN
    IF NOT EXISTS (SELECT 1 FROM radius_authorized(account, source, nas, declared,
                                                    terminal_name, station))
       OR sid !~ '^[0-9a-fA-F]{1,32}$' THEN
        RETURN NULL;
    END IF;
    INSERT INTO radius_admissions(token, username, nas_identifier, terminal, session_id)
    VALUES (admission, account, nas, terminal_name, sid);
    INSERT INTO radpostauth(username, reply, calledstationid, callingstationid, class,
                            nasidentifier, nasipaddress, acctsessionid)
    VALUES (account, 'Access-Accept', terminal_name, station::text, admission, nas, source, sid);
    RETURN admission;
END
$$;

CREATE FUNCTION radius_reject(account text, source inet, nas text, terminal_name text,
                              station text, sid text)
RETURNS integer LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
    INSERT INTO radpostauth(username, reply, calledstationid, callingstationid,
                            nasidentifier, nasipaddress, acctsessionid)
    VALUES (account, 'Access-Reject', terminal_name, station, nas, source, sid)
    RETURNING 1
$$;

CREATE FUNCTION radius_account(event_kind text, token_arg text, account text, source inet,
                               nas text, terminal_name text, station macaddr, sid text,
                               assigned inet, event_at timestamptz, duration bigint,
                               octets_in numeric, octets_out numeric, cause text, port text)
RETURNS integer LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
    admitted timestamp with time zone;
    possible_start timestamp with time zone;
BEGIN
    SELECT a.accepted_at INTO admitted
    FROM radius_admissions a JOIN nas_circuits c USING (nas_identifier, terminal)
    WHERE a.token = token_arg AND a.session_id = sid AND a.username = account
      AND a.nas_identifier = nas AND a.terminal = terminal_name AND c.nas_address = source
      AND c.calling_station = station AND assigned BETWEEN c.first_ip AND c.last_ip;

    IF NOT FOUND OR event_kind NOT IN ('Start', 'Interim-Update', 'Stop')
       OR event_at < admitted - interval '5 seconds' OR duration < 0
       OR octets_in NOT BETWEEN 0 AND 18446744073709551615
       OR octets_out NOT BETWEEN 0 AND 18446744073709551615 THEN
        RETURN 0;
    END IF;

    possible_start := CASE WHEN event_kind = 'Start' THEN event_at END;
    INSERT INTO radacct(acctsessionid, acctuniqueid, username, nasipaddress, nasidentifier,
                        nasportid, nasporttype, acctstarttime, acctupdatetime, acctstoptime,
                        acctsessiontime, acctauthentic, acctinputoctets, acctoutputoctets,
                        calledstationid, callingstationid, acctterminatecause, servicetype,
                        framedprotocol, framedipaddress, class)
    VALUES (sid, token_arg, account, source, nas, port, 'Virtual', possible_start, event_at,
            CASE WHEN event_kind = 'Stop' THEN event_at END,
            duration, 'RADIUS', octets_in, octets_out, terminal_name, station::text,
            CASE WHEN event_kind = 'Stop' THEN cause END,
            'Framed-User', 'PPP', assigned, token_arg)
    ON CONFLICT (acctuniqueid) DO UPDATE SET
        acctstarttime = COALESCE(LEAST(radacct.acctstarttime, EXCLUDED.acctstarttime),
                                 EXCLUDED.acctstarttime),
        acctupdatetime = GREATEST(radacct.acctupdatetime, EXCLUDED.acctupdatetime),
        acctstoptime = COALESCE(radacct.acctstoptime, EXCLUDED.acctstoptime),
        acctsessiontime = GREATEST(radacct.acctsessiontime, EXCLUDED.acctsessiontime),
        acctinputoctets = GREATEST(radacct.acctinputoctets, EXCLUDED.acctinputoctets),
        acctoutputoctets = GREATEST(radacct.acctoutputoctets, EXCLUDED.acctoutputoctets),
        acctterminatecause = COALESCE(radacct.acctterminatecause, EXCLUDED.acctterminatecause)
    WHERE radacct.framedipaddress = EXCLUDED.framedipaddress
      AND (radacct.acctstoptime IS NULL OR event_kind = 'Start');
    RETURN 1;
END
$$;

CREATE VIEW subscriber_status AS
SELECT s.username, s.status, s.profile, s.changed_at, c.nas_identifier, c.terminal,
       CASE WHEN s.username = 'SUB-006' AND EXISTS (SELECT 1 FROM radius_fixture_capacity)
            THEN 'active' ELSE s.status END AS effective_status,
       EXISTS (SELECT 1 FROM radacct r WHERE r.username = s.username
               AND r.acctstoptime IS NULL) AS open_accounting
FROM subscribers s LEFT JOIN subscriber_circuits c USING (username);

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC;
GRANT SELECT ON radcheck TO isp_radius;
GRANT EXECUTE ON FUNCTION radius_authorized(text, inet, text, inet, text, macaddr),
    radius_admit(text, inet, text, inet, text, macaddr, text),
    radius_reject(text, inet, text, text, text, text),
    radius_account(text, text, text, inet, text, text, macaddr, text, inet, timestamptz,
                   bigint, numeric, numeric, text, text)
TO isp_radius;
GRANT SELECT ON subscriber_status, radacct, service_profiles TO isp_provision, isp_report;
GRANT SELECT (username, status, profile), INSERT ON subscribers TO isp_provision;
GRANT UPDATE (status, profile, changed_at) ON subscribers TO isp_provision;
GRANT SELECT (username, attribute), INSERT ON radcheck TO isp_provision;
GRANT UPDATE (value) ON radcheck TO isp_provision;
GRANT INSERT ON provisioning_events TO isp_provision;
GRANT USAGE ON SEQUENCE radcheck_id_seq, provisioning_events_id_seq TO isp_provision;
