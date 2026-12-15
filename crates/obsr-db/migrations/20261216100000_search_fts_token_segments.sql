CREATE FUNCTION search_vectors_v2(document text) RETURNS SETOF tsvector
LANGUAGE plpgsql IMMUTABLE STRICT PARALLEL SAFE
SET search_path = pg_catalog
AS $$
DECLARE
    window_bytes CONSTANT integer := 32768;
    max_position CONSTANT integer := 16383;
    max_lexeme_bytes CONSTANT integer := 2047;
    data bytea;
    data_bytes integer := octet_length(document);
    has_markup boolean;
    pos integer := 0;
    stop integer;
    boundary integer;
    use_parser boolean;
    span text;
    mapped_types integer[];
    token text;
    lexeme text;
    lexeme_bytes integer;
    payload_bytes integer;
    lexeme_position integer;
    entries text[];
BEGIN
    IF data_bytes = 0 THEN
        RETURN;
    END IF;
    IF data_bytes <= window_bytes THEN
        RETURN NEXT to_tsvector('pg_catalog.simple', document);
        RETURN;
    END IF;

    -- Markup can carry parser state across whitespace (e.g. a tag attribute
    -- or comment). Parse such documents intact, but still bound each vector.
    has_markup := strpos(document COLLATE "C", '<') > 0;
    IF NOT has_markup THEN
        data := convert_to(document, 'UTF8');
        data_bytes := length(data);
    END IF;

    WHILE pos < data_bytes LOOP
        use_parser := has_markup;
        IF has_markup THEN
            stop := data_bytes;
            span := document;
        ELSE
            stop := least(pos + window_bytes, data_bytes);
            IF stop < data_bytes THEN
                boundary := stop;
                WHILE boundary > pos AND get_byte(data, boundary - 1) NOT IN (9,10,11,12,13,32) LOOP
                    boundary := boundary - 1;
                END LOOP;
                IF boundary > pos THEN
                    stop := boundary;
                ELSE
                    -- Give the parser the complete run, not two pieces of a
                    -- word, compound, URL, or other punctuation-bearing token.
                    use_parser := true;
                    WHILE stop < data_bytes AND get_byte(data, stop) NOT IN (9,10,11,12,13,32) LOOP
                        stop := stop + 1;
                    END LOOP;
                END IF;
            END IF;
            span := convert_from(substring(data FROM pos + 1 FOR stop - pos), 'UTF8');
        END IF;
        pos := stop;

        IF NOT use_parser THEN
            RETURN NEXT to_tsvector('pg_catalog.simple', span);
            CONTINUE;
        END IF;

        IF mapped_types IS NULL THEN
            mapped_types := ARRAY(
                SELECT maptokentype FROM pg_ts_config_map
                WHERE mapcfg = 'pg_catalog.simple'::regconfig
            );
        END IF;
        entries := '{}';
        payload_bytes := 0;
        lexeme_position := 0;
        FOR token IN
            SELECT parsed.token
            FROM ts_parse('pg_catalog.default', span) WITH ORDINALITY parsed
            WHERE parsed.tokid = ANY(mapped_types)
              AND octet_length(parsed.token) <= max_lexeme_bytes
            ORDER BY parsed.ordinality
        LOOP
            -- The built-in simple dictionary emits one lexeme per mapped
            -- token. Unmapped blanks/markup and oversized tokens take no slot.
            lexeme := (ts_lexize('pg_catalog.simple', token))[1];
            lexeme_bytes := octet_length(lexeme);
            IF lexeme_position = max_position OR
               (lexeme_bytes <= max_lexeme_bytes AND payload_bytes + lexeme_bytes > window_bytes) THEN
                IF payload_bytes > 0 THEN
                    RETURN NEXT array_to_string(entries, ' ')::tsvector;
                END IF;
                entries := '{}';
                payload_bytes := 0;
                lexeme_position := 0;
            END IF;
            lexeme_position := lexeme_position + 1;
            IF lexeme_bytes <= max_lexeme_bytes THEN
                -- Encode tsvector input, not SQL literals or searchable text.
                -- In particular, the cast must not split normalized compounds.
                entries := array_append(entries, '''' ||
                    replace(replace(lexeme, E'\\', E'\\\\'), '''', '''''') ||
                    ''':' || lexeme_position);
                payload_bytes := payload_bytes + lexeme_bytes;
            END IF;
        END LOOP;
        IF payload_bytes > 0 THEN
            RETURN NEXT array_to_string(entries, ' ')::tsvector;
        END IF;
    END LOOP;
END
$$;

-- GIN indexes the same lexemes that are used for ranking. Bind the function
-- dependency now so the old and new index expressions survive the name swap.
CREATE FUNCTION search_lexemes_v2(document text) RETURNS text[]
LANGUAGE sql IMMUTABLE STRICT PARALLEL SAFE
BEGIN ATOMIC
    SELECT ARRAY(SELECT unnest(tsvector_to_array(v)) FROM search_vectors_v2(document) v);
END;
