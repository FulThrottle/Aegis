#!/bin/sh
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
    --set=aegis_password="$(cat /run/secrets/aegis_password)" \
    --set=synapse_password="$(cat /run/secrets/synapse_password)" <<'SQL'
CREATE ROLE aegis LOGIN PASSWORD :'aegis_password';
CREATE ROLE synapse LOGIN PASSWORD :'synapse_password';
CREATE DATABASE aegis OWNER aegis TEMPLATE template0 ENCODING 'UTF8' LC_COLLATE 'C' LC_CTYPE 'C';
CREATE DATABASE aegis_tests OWNER aegis TEMPLATE template0 ENCODING 'UTF8' LC_COLLATE 'C' LC_CTYPE 'C';
CREATE DATABASE synapse OWNER synapse TEMPLATE template0 ENCODING 'UTF8' LC_COLLATE 'C' LC_CTYPE 'C';
REVOKE CONNECT ON DATABASE aegis FROM PUBLIC;
REVOKE CONNECT ON DATABASE aegis_tests FROM PUBLIC;
REVOKE CONNECT ON DATABASE synapse FROM PUBLIC;
GRANT CONNECT ON DATABASE aegis,aegis_tests TO aegis;
GRANT CONNECT ON DATABASE synapse TO synapse;
SQL
