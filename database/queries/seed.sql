INSERT INTO service_profiles (name, download_kbps, upload_kbps)
SELECT profile, down_kbps, up_kbps FROM profile_seed ON CONFLICT DO NOTHING;

INSERT INTO subscribers (username, status, profile)
SELECT username, status, profile FROM account_seed ON CONFLICT DO NOTHING;

INSERT INTO radcheck (username, attribute, op, value)
SELECT username, 'Cleartext-Password', ':=', credential FROM account_seed
ON CONFLICT DO NOTHING;

INSERT INTO nas_circuits (nas_identifier, nas_address, terminal, calling_station, first_ip, last_ip)
SELECT nas, address, terminal, station, first_ip, last_ip FROM circuit_seed
ON CONFLICT DO NOTHING;

INSERT INTO subscriber_circuits (username, nas_identifier, terminal)
SELECT username, nas, terminal FROM circuit_seed ON CONFLICT DO NOTHING;
