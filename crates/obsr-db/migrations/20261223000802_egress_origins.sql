SET LOCAL lock_timeout = '5s';

CREATE TABLE egress_origins (
    host text COLLATE "C" NOT NULL,
    port integer NOT NULL,
    created_by bigint NOT NULL REFERENCES users (id),
    created_at timestamptz NOT NULL DEFAULT statement_timestamp(),
    PRIMARY KEY (host, port),
    CONSTRAINT egress_origins_host_check CHECK (
        octet_length(host) <= 253
        AND host ~ '^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$'
        AND host !~ '\.([0-9]+|0x[0-9a-f]*)$'
    ),
    CONSTRAINT egress_origins_port_check CHECK (port BETWEEN 1 AND 65535)
);
