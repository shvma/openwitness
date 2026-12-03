CREATE SCHEMA ow_history;
REVOKE ALL ON SCHEMA ow_history FROM PUBLIC;

CREATE TABLE ow_history.fixture (
    singleton boolean PRIMARY KEY CHECK (singleton),
    source_id text NOT NULL CHECK (source_id ~ '^[0-9a-f]{64}$'),
    revision bigint NOT NULL CHECK (revision >= 0),
    label text NOT NULL CHECK (octet_length(label) BETWEEN 1 AND 200),
    visibility text NOT NULL CHECK (visibility IN ('private', 'team'))
);
CREATE TABLE ow_history.changes (
    revision bigint PRIMARY KEY CHECK (revision > 0),
    label text NOT NULL CHECK (octet_length(label) BETWEEN 1 AND 200),
    visibility text NOT NULL CHECK (visibility IN ('private', 'team')),
    intent_sha256 text UNIQUE CHECK (intent_sha256 ~ '^[0-9a-f]{64}$')
);
CREATE INDEX changes_team_revision ON ow_history.changes (revision) WHERE visibility = 'team';

CREATE TABLE ow_history.windows (
    window_id text PRIMARY KEY CHECK (window_id ~ '^[A-Za-z0-9_.-]{1,128}$'),
    run_id text NOT NULL CHECK (run_id ~ '^[A-Za-z0-9_./-]{1,128}$'),
    artifact_sha256 text NOT NULL CHECK (artifact_sha256 ~ '^[0-9a-f]{64}$'),
    opened_at bigint NOT NULL CHECK (opened_at > 0),
    start_revision bigint NOT NULL,
    start_label text NOT NULL,
    start_visibility text NOT NULL,
    closed_at bigint,
    end_revision bigint,
    end_label text,
    end_visibility text,
    CHECK (
        (closed_at IS NULL AND end_revision IS NULL AND end_label IS NULL AND end_visibility IS NULL)
        OR
        (closed_at IS NOT NULL AND closed_at >= opened_at AND end_revision IS NOT NULL
            AND end_revision >= start_revision AND end_label IS NOT NULL AND end_visibility IS NOT NULL)
    )
);

CREATE FUNCTION ow_history.mutate(p_label text, p_visibility text, p_intent text, p_expires_at bigint)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    latest ow_history.fixture%ROWTYPE;
BEGIN
    IF (p_label IS NULL) = (p_visibility IS NULL)
        OR (p_label IS NOT NULL AND octet_length(p_label) NOT BETWEEN 1 AND 200)
        OR (p_visibility IS NOT NULL AND p_visibility NOT IN ('private', 'team'))
        OR (p_intent IS NOT NULL AND (p_label IS NULL OR p_intent !~ '^[0-9a-f]{64}$'))
        OR (p_intent IS NULL) <> (p_expires_at IS NULL)
    THEN
        RETURN NULL;
    END IF;

    -- Mutations and window bounds share the fixture row as their serialization point.
    SELECT * INTO STRICT latest FROM ow_history.fixture WHERE singleton FOR UPDATE;
    IF p_expires_at <= extract(epoch FROM clock_timestamp()) THEN
        RETURN NULL;
    END IF;
    IF p_intent IS NOT NULL AND EXISTS (
        SELECT 1 FROM ow_history.changes WHERE intent_sha256 = p_intent
    ) THEN
        RETURN NULL;
    END IF;

    UPDATE ow_history.fixture SET
        revision = latest.revision + 1,
        label = coalesce(p_label, latest.label),
        visibility = coalesce(p_visibility, latest.visibility)
    WHERE singleton
    RETURNING * INTO STRICT latest;

    INSERT INTO ow_history.changes (revision, label, visibility, intent_sha256)
    VALUES (latest.revision, latest.label, latest.visibility, p_intent);
    RETURN latest.revision;
END
$$;

CREATE FUNCTION ow_history.observe(p_intent text)
RETURNS TABLE (label text, revision bigint, written_label text, written_revision bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT f.label, f.revision, c.label, c.revision
    FROM ow_history.fixture f
    LEFT JOIN ow_history.changes c ON c.intent_sha256 = p_intent
    WHERE f.singleton
$$;

CREATE FUNCTION ow_history.open_window(p_window text, p_run text, p_artifact text)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    current_fixture ow_history.fixture%ROWTYPE;
BEGIN
    SELECT * INTO STRICT current_fixture FROM ow_history.fixture WHERE singleton FOR UPDATE;
    INSERT INTO ow_history.windows (
        window_id, run_id, artifact_sha256, opened_at, start_revision, start_label, start_visibility
    ) VALUES (
        p_window, p_run, p_artifact, floor(extract(epoch FROM clock_timestamp()))::bigint,
        current_fixture.revision, current_fixture.label, current_fixture.visibility
    );
END
$$;

CREATE FUNCTION ow_history.close_window(p_window text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    current_fixture ow_history.fixture%ROWTYPE;
BEGIN
    SELECT * INTO STRICT current_fixture FROM ow_history.fixture WHERE singleton FOR UPDATE;
    UPDATE ow_history.windows SET
        closed_at = floor(extract(epoch FROM clock_timestamp()))::bigint,
        end_revision = current_fixture.revision,
        end_label = current_fixture.label,
        end_visibility = current_fixture.visibility
    WHERE window_id = p_window AND closed_at IS NULL;

    -- Repeating a close returns the original immutable bounds.
    RETURN EXISTS (SELECT 1 FROM ow_history.windows WHERE window_id = p_window);
END
$$;

CREATE FUNCTION ow_history.read_window(p_window text)
RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT jsonb_build_object(
        'schema', 'openwitness.change-history/v1',
        'resource', 'fixture',
        'source_id', f.source_id,
        'window_id', w.window_id,
        'run_id', w.run_id,
        'artifact_sha256', w.artifact_sha256,
        'opened_at', w.opened_at,
        'closed_at', w.closed_at,
        'start', jsonb_build_object(
            'revision', w.start_revision, 'label', w.start_label, 'visibility', w.start_visibility
        ),
        'end', jsonb_build_object(
            'revision', w.end_revision, 'label', w.end_label, 'visibility', w.end_visibility
        ),
        'truncated', w.end_revision - w.start_revision > 256,
        'events', coalesce((
            SELECT jsonb_agg(to_jsonb(event) ORDER BY event.revision)
            FROM (
                (
                    SELECT c.revision, c.label, c.visibility, c.intent_sha256
                    FROM ow_history.changes c
                    WHERE c.revision > w.start_revision
                        AND c.revision <= CASE WHEN w.end_revision - w.start_revision >= 255
                            THEN w.start_revision + 255 ELSE w.end_revision END
                    ORDER BY c.revision
                    LIMIT 255
                )
                UNION ALL
                SELECT c.revision, c.label, c.visibility, c.intent_sha256
                FROM ow_history.changes c
                WHERE c.revision = CASE WHEN w.end_revision - w.start_revision >= 256 THEN
                    coalesce((
                        -- In a truncated range, retain the first later visibility violation.
                        SELECT t.revision FROM ow_history.changes t
                        WHERE w.end_revision - w.start_revision > 256 AND t.visibility = 'team'
                            AND t.revision >= w.start_revision + 256 AND t.revision <= w.end_revision
                        ORDER BY t.revision
                        LIMIT 1
                    ), w.start_revision + 256)
                END
            ) event
        ), '[]'::jsonb)
    )
    FROM ow_history.windows w CROSS JOIN ow_history.fixture f
    WHERE w.window_id = p_window AND w.closed_at IS NOT NULL AND f.singleton
$$;

REVOKE ALL ON ALL TABLES IN SCHEMA ow_history FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA ow_history FROM PUBLIC;
GRANT USAGE ON SCHEMA ow_history TO ow_history_writer, ow_history_observer;
GRANT EXECUTE ON FUNCTION ow_history.mutate(text, text, text, bigint), ow_history.observe(text)
    TO ow_history_writer;
GRANT EXECUTE ON FUNCTION ow_history.open_window(text, text, text),
    ow_history.close_window(text), ow_history.read_window(text) TO ow_history_observer;
