BEGIN;

-- T08 database safety guard

DO $$
BEGIN
    IF current_database() NOT IN (
        'neondb', 'passkey_test'
    ) OR current_user <> 'neondb_owner' THEN
        RAISE EXCEPTION 'Unexpected database or role';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_tables
        WHERE schemaname = 'public'
    ) THEN
        RAISE EXCEPTION 'Public schema is not empty';
    END IF;
END
$$;

-- 1. Users

CREATE TABLE public.users (
    id BIGINT GENERATED ALWAYS AS IDENTITY
        PRIMARY KEY,

    username VARCHAR(50) NOT NULL UNIQUE,

    user_handle BYTEA NOT NULL UNIQUE,

    auth_version BIGINT NOT NULL DEFAULT 0,

    created_at TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT users_username_format
        CHECK (
            username ~ '^[a-z0-9][a-z0-9_-]{2,49}$'
        ),

    CONSTRAINT users_handle_length
        CHECK (octet_length(user_handle) = 32),

    CONSTRAINT users_auth_version_valid
        CHECK (auth_version >= 0)
);

-- 2. WebAuthn credentials
-- Public keys only. Never store private keys.

CREATE TABLE public.passkey_credentials (
    credential_id BYTEA PRIMARY KEY,

    user_id BIGINT NOT NULL
        REFERENCES public.users(id)
        ON DELETE CASCADE,

    public_key_cose BYTEA NOT NULL,

    signature_count BIGINT NOT NULL DEFAULT 0,

    nickname VARCHAR(80) NOT NULL,

    transports TEXT[] NOT NULL
        DEFAULT ARRAY[]::TEXT[],

    created_at TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    last_used_at TIMESTAMPTZ,

    CONSTRAINT credential_id_valid
        CHECK (octet_length(credential_id) > 0),

    CONSTRAINT public_key_valid
        CHECK (octet_length(public_key_cose) > 0),

    CONSTRAINT signature_count_valid
        CHECK (
            signature_count BETWEEN 0 AND 4294967295
        ),

    CONSTRAINT nickname_valid
        CHECK (length(btrim(nickname)) > 0)
);

CREATE INDEX idx_credentials_user_id
    ON public.passkey_credentials(user_id);

-- 3. Synthetic private workspace content

CREATE TABLE public.private_items (
    id BIGINT GENERATED ALWAYS AS IDENTITY
        PRIMARY KEY,

    user_id BIGINT NOT NULL
        REFERENCES public.users(id)
        ON DELETE CASCADE,

    category VARCHAR(30) NOT NULL,

    title VARCHAR(150) NOT NULL,

    content TEXT NOT NULL,

    created_at TIMESTAMPTZ NOT NULL
        DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT private_category_valid
        CHECK (
            category IN (
                'PROJECT_MEMO',
                'LEARNING_PLAN',
                'REFLECTION'
            )
        ),

    CONSTRAINT private_title_valid
        CHECK (length(btrim(title)) > 0),

    CONSTRAINT private_content_valid
        CHECK (length(btrim(content)) > 0)
);

CREATE INDEX idx_private_items_user_id
    ON public.private_items(user_id);

-- 4. Remove unnecessary permissions

REVOKE ALL ON SCHEMA public
    FROM PUBLIC, passkey_app, passkey_test_app;

REVOKE ALL ON TABLE
    public.users,
    public.passkey_credentials,
    public.private_items
    FROM PUBLIC, passkey_app, passkey_test_app;

REVOKE ALL ON SEQUENCE
    public.users_id_seq,
    public.private_items_id_seq
    FROM PUBLIC, passkey_app, passkey_test_app;

-- 5. Grant privileges to the correct app role

DO $$
DECLARE
    app_role TEXT;
BEGIN
    app_role := CASE current_database()
        WHEN 'neondb' THEN 'passkey_app'
        WHEN 'passkey_test' THEN 'passkey_test_app'
    END;

    EXECUTE format(
        'GRANT USAGE ON SCHEMA public TO %I',
        app_role
    );

    EXECUTE format(
        'GRANT SELECT, INSERT ON TABLE public.users TO %I',
        app_role
    );

    EXECUTE format(
        'GRANT UPDATE (auth_version) ON TABLE public.users TO %I',
        app_role
    );

    EXECUTE format(
        'GRANT SELECT, INSERT, DELETE ON TABLE public.passkey_credentials TO %I',
        app_role
    );

    EXECUTE format(
        'GRANT UPDATE (signature_count, last_used_at) ON TABLE public.passkey_credentials TO %I',
        app_role
    );

    EXECUTE format(
        'GRANT SELECT, INSERT ON TABLE public.private_items TO %I',
        app_role
    );

    EXECUTE format(
        'GRANT USAGE ON SEQUENCE public.users_id_seq, public.private_items_id_seq TO %I',
        app_role
    );
END
$$;

COMMIT;

-- 6. Verify the resulting tables

SELECT
    current_database() AS db,
    tablename AS table_name,
    tableowner AS owner
FROM pg_tables
WHERE schemaname = 'public'
ORDER BY tablename;