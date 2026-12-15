SET LOCAL lock_timeout = '5s';

-- A single tsvector cannot hold 1 MiB of lexemes and positions. Work in
-- bounded UTF-8 byte windows so later chunks don't rescan the text prefix.
CREATE FUNCTION search_vectors(document text) RETURNS SETOF tsvector
LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE AS $$
DECLARE
    data bytea := convert_to(document, 'UTF8');
    pos integer := 0;
    stop integer;
    boundary integer;
BEGIN
    WHILE pos < length(data) LOOP
        stop := least(pos + 32768, length(data));
        IF stop < length(data) THEN
            -- Prefer whitespace, including the separator in the current
            -- window. Without any, still make progress at a character edge.
            boundary := stop;
            WHILE boundary > pos AND get_byte(data, boundary - 1) NOT IN (9,10,11,12,13,32) LOOP
                boundary := boundary - 1;
            END LOOP;
            IF boundary > pos THEN
                stop := boundary;
            ELSE
                WHILE (get_byte(data, stop) & 192) = 128 LOOP
                    stop := stop - 1;
                END LOOP;
            END IF;
        END IF;
        RETURN NEXT to_tsvector('pg_catalog.simple',
            convert_from(substring(data FROM pos + 1 FOR stop - pos), 'UTF8'));
        pos := stop;
    END LOOP;
END
$$;

-- GIN indexes individual lexemes, not a concatenated (size-limited) vector.
-- Array containment preserves plain AND queries spanning several segments.
CREATE FUNCTION search_lexemes(document text) RETURNS text[]
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
BEGIN ATOMIC
    SELECT ARRAY(SELECT unnest(tsvector_to_array(v)) FROM search_vectors(document) v);
END;
