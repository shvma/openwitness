-- Use the same lock order as mutation and window operations, including during upgrades.
LOCK TABLE ow_history.fixture IN ACCESS EXCLUSIVE MODE;

CREATE TABLE IF NOT EXISTS ow_history.idempotent_operations (
    tenant text COLLATE "C" NOT NULL CHECK (tenant ~ '^[A-Za-z0-9._-]{1,128}$'),
    operation_id text COLLATE "C" NOT NULL CHECK (operation_id ~ '^[A-Za-z0-9._-]{1,128}$'),
    request_sha256 text NOT NULL CHECK (request_sha256 ~ '^[0-9a-f]{64}$'),
    revision bigint NOT NULL UNIQUE REFERENCES ow_history.changes (revision),
    PRIMARY KEY (tenant, operation_id)
);

CREATE TABLE IF NOT EXISTS ow_history.idempotent_replays (
    intent_sha256 text PRIMARY KEY CHECK (intent_sha256 ~ '^[0-9a-f]{64}$'),
    revision bigint NOT NULL REFERENCES ow_history.idempotent_operations (revision)
);

-- A committed intent and a replay alias are mutually exclusive, including for
-- the pre-existing mutation function used by older stand replicas.
CREATE OR REPLACE FUNCTION ow_history.guard_committed_intent()
RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM ow_history.idempotent_replays r WHERE r.intent_sha256 = NEW.intent_sha256
    ) THEN
        RAISE EXCEPTION 'intent already recorded as an idempotent replay'
            USING ERRCODE = 'unique_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE OR REPLACE TRIGGER guard_committed_intent BEFORE INSERT ON ow_history.changes
FOR EACH ROW WHEN (NEW.intent_sha256 IS NOT NULL)
EXECUTE FUNCTION ow_history.guard_committed_intent();

CREATE OR REPLACE FUNCTION ow_history.mutate_idempotent(
    p_label text, p_intent text, p_expires_at bigint,
    p_source_id text, p_tenant text, p_operation_id text, p_request_sha256 text
)
RETURNS TABLE (disposition text, written_intent text, written_label text, written_revision bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    actual_source text;
    existing ow_history.idempotent_operations%ROWTYPE;
    original ow_history.changes%ROWTYPE;
BEGIN
    disposition := 'rejected';
    IF (octet_length(p_label) BETWEEN 1 AND 200
        AND p_intent ~ '^[0-9a-f]{64}$'
        AND p_source_id ~ '^[0-9a-f]{64}$'
        AND p_tenant ~ '^[A-Za-z0-9._-]{1,128}$'
        AND p_operation_id ~ '^[A-Za-z0-9._-]{1,128}$'
        AND p_request_sha256 ~ '^[0-9a-f]{64}$') IS NOT TRUE
        OR p_expires_at IS NULL
    THEN
        RETURN NEXT;
        RETURN;
    END IF;

    -- Check the pinned database and the grant after acquiring the write lock.
    SELECT f.source_id INTO STRICT actual_source
    FROM ow_history.fixture f WHERE f.singleton FOR UPDATE;
    IF actual_source <> p_source_id OR p_expires_at <= extract(epoch FROM clock_timestamp())
        OR EXISTS (SELECT 1 FROM ow_history.changes c WHERE c.intent_sha256 = p_intent)
        OR EXISTS (SELECT 1 FROM ow_history.idempotent_replays r WHERE r.intent_sha256 = p_intent)
    THEN
        RETURN NEXT;
        RETURN;
    END IF;

    SELECT * INTO existing FROM ow_history.idempotent_operations o
    WHERE o.tenant = p_tenant AND o.operation_id = p_operation_id;

    IF FOUND THEN
        SELECT * INTO STRICT original FROM ow_history.changes c WHERE c.revision = existing.revision;
        IF existing.request_sha256 <> p_request_sha256 OR original.label <> p_label THEN
            disposition := 'conflict';
            RETURN NEXT;
            RETURN;
        END IF;
        INSERT INTO ow_history.idempotent_replays (intent_sha256, revision)
        VALUES (p_intent, original.revision);
        disposition := 'reused';
        written_intent := original.intent_sha256;
        written_label := original.label;
        written_revision := original.revision;
    ELSE
        written_revision := ow_history.mutate(p_label, NULL, p_intent, p_expires_at);
        IF written_revision IS NULL THEN
            RETURN NEXT;
            RETURN;
        END IF;
        INSERT INTO ow_history.idempotent_operations (tenant, operation_id, request_sha256, revision)
        VALUES (p_tenant, p_operation_id, p_request_sha256, written_revision);
        disposition := 'applied';
        written_intent := p_intent;
        written_label := p_label;
    END IF;
    RETURN NEXT;
END
$$;

CREATE OR REPLACE FUNCTION ow_history.observe_idempotent(p_intent text)
RETURNS TABLE (
    label text, revision bigint, written_intent text, written_label text, written_revision bigint,
    source_id text, tenant text, operation_id text, request_sha256 text, disposition text
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $$
    SELECT f.label, f.revision, coalesce(c.intent_sha256, original.intent_sha256),
        coalesce(c.label, original.label), coalesce(c.revision, original.revision),
        f.source_id,
        o.tenant, o.operation_id, o.request_sha256,
        CASE WHEN r.intent_sha256 IS NOT NULL THEN 'reused'
            WHEN o.revision IS NOT NULL THEN 'applied' END
    FROM ow_history.fixture f
    LEFT JOIN ow_history.changes c ON c.intent_sha256 = p_intent
    LEFT JOIN ow_history.idempotent_replays r ON r.intent_sha256 = p_intent
    LEFT JOIN ow_history.idempotent_operations o ON o.revision = coalesce(c.revision, r.revision)
    LEFT JOIN ow_history.changes original ON original.revision = r.revision
    WHERE f.singleton
$$;

REVOKE ALL ON ow_history.idempotent_operations, ow_history.idempotent_replays FROM PUBLIC;
REVOKE ALL ON FUNCTION ow_history.guard_committed_intent(),
    ow_history.mutate_idempotent(text, text, bigint, text, text, text, text),
    ow_history.observe_idempotent(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ow_history.mutate_idempotent(text, text, bigint, text, text, text, text),
    ow_history.observe_idempotent(text) TO ow_history_writer;
