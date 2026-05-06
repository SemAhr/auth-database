-- =============================================================================
-- Migration: 003_enrollment_function.sql
-- =============================================================================
-- Description: Creates PL/pgSQL functions for client enrollment process
-- These functions manage the complete enrollment lifecycle:
--   1. Client registration (creates PENDING client)
--   2. Enrollment initialization (generates one-time nonce)
--   3. Enrollment completion (validates nonce and stores public key)
--
-- The enrollment process is a security mechanism to allow clients to prove
-- possession of a private key before they can authenticate users.
--
-- Error Code Mapping:
--   P0400 → HTTP 400 Bad Request (validation errors)
--   P0401 → HTTP 401 Unauthorized (authentication/authorization)
--   P0403 → HTTP 403 Forbidden (security/policy violations)
--   P0404 → HTTP 404 Not Found (resource not found)
--   P0409 → HTTP 409 Conflict (state conflicts/duplicates)
-- =============================================================================


-- =============================================================================
-- FUNCTION: register_client
-- =============================================================================
-- Purpose:
--   Registers a new client in PENDING status so it can begin the enrollment flow.
--
-- Parameters:
--   p_ip_address INET - IP address of the client being registered.
--
-- Returns:
--   UUID
--   - Identifier of the newly created client.
--
-- Business Rules:
--   - The IP address is required.
--   - A client IP address can only be registered once.
--   - Newly registered clients always start in PENDING status.
--
-- Error Codes:
--   P0400 - Invalid input parameters.
--   P0409 - A client with the same IP address is already registered.
--
-- Side Effects:
--   - Inserts a new row into clients.
--
-- Notes:
--   - This function only registers the client.
--   - Enrollment is completed later through start_enrollment and complete_enrollment.
-- =============================================================================
CREATE OR REPLACE FUNCTION register_client(
    p_ip_address INET
)
RETURNS UUID
LANGUAGE plpgsql
AS $$
DECLARE
    v_client_id UUID;
BEGIN
    IF p_ip_address IS NULL THEN
        RAISE EXCEPTION '400|IP address cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    INSERT INTO clients (
        ip_address,
        status
    )
    VALUES (
        p_ip_address,
        'PENDING'
    )
    RETURNING id INTO v_client_id;

    RETURN v_client_id;

EXCEPTION
    WHEN unique_violation THEN
        RAISE EXCEPTION '409|Client with this IP address is already registered'
            USING ERRCODE = 'P0409';
END;
$$;


-- =============================================================================
-- FUNCTION: start_enrollment
-- =============================================================================
-- Purpose:
--   Starts the client enrollment process by returning a valid one-time nonce.
--
-- Parameters:
--   p_ip_address INET - IP address of the client requesting enrollment.
--   p_client_id UUID - Identifier of the client starting enrollment.
--   p_ttl INTERVAL - Lifetime of the generated nonce.
--
-- Returns:
--   TABLE (
--     enrollment_id UUID,
--     nonce UUID,
--     expires_at TIMESTAMPTZ
--   )
--   - enrollment_id: Identifier of the enrollment_nonces record.
--   - nonce: One-time nonce used to complete enrollment.
--   - expires_at: Expiration timestamp of the nonce.
--
-- Business Rules:
--   - The client must exist.
--   - The provided IP address must match the registered client IP.
--   - Enrollment cannot start if the client is already COMPLETED.
--   - Enrollment cannot continue if the client is in FAILED state.
--   - If a valid unused nonce already exists, it is returned instead of creating a new one.
--   - If no valid nonce exists, a new one is created.
--
-- Error Codes:
--   P0400 - Invalid input parameters or invalid TTL.
--   P0403 - Client IP mismatch.
--   P0404 - Client not found.
--   P0409 - Client already enrolled or in a conflicting enrollment state.
--
-- Side Effects:
--   - May insert a new row into enrollment_nonces.
--   - Locks the client row to avoid concurrent enrollment conflicts.
--
-- Notes:
--   - This function is idempotent while a valid unused nonce still exists.
--   - Returned nonces are one-time use and expire automatically by timestamp validation.
-- =============================================================================
CREATE OR REPLACE FUNCTION start_enrollment(
    p_ip_address INET,
    p_client_id UUID,
    p_ttl INTERVAL DEFAULT INTERVAL '10 minutes'
)
RETURNS TABLE (
    enrollment_id UUID,
    nonce UUID,
    expires_at TIMESTAMPTZ
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_client_status client_status;
    v_stored_ip_address INET;
    v_nonce_expiration TIMESTAMPTZ;
BEGIN
    IF p_client_id IS NULL THEN
        RAISE EXCEPTION '400|Client ID cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_ip_address IS NULL THEN
        RAISE EXCEPTION '400|IP address cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_ttl IS NULL OR p_ttl <= INTERVAL '0 seconds' THEN
        RAISE EXCEPTION '400|TTL must be a positive interval'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_ttl > INTERVAL '1 hour' THEN
        RAISE EXCEPTION '400|TTL is too long (maximum 1 hour)'
            USING ERRCODE = 'P0400';
    END IF;

    SELECT
        status,
        ip_address
    INTO
        v_client_status,
        v_stored_ip_address
    FROM clients
    WHERE id = p_client_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION '404|Client not found'
            USING ERRCODE = 'P0404';
    END IF;

    IF v_stored_ip_address <> p_ip_address THEN
        RAISE EXCEPTION '403|Client IP mismatch'
            USING ERRCODE = 'P0403';
    END IF;

    IF v_client_status = 'COMPLETED' THEN
        RAISE EXCEPTION '409|Client is already enrolled'
            USING ERRCODE = 'P0409';
    END IF;

    IF v_client_status = 'FAILED' THEN
        RAISE EXCEPTION '409|Client enrollment has failed'
            USING ERRCODE = 'P0409';
    END IF;

    IF v_client_status = 'REVOKED' THEN
        RAISE EXCEPTION '409|Client has been revoked'
            USING ERRCODE = 'P0409';
    END IF;

    RETURN QUERY
    SELECT
        en.id,
        en.nonce,
        en.expires_at
    FROM enrollment_nonces en
    WHERE en.client_id = p_client_id
      AND en.used_at IS NULL
      AND en.expires_at > now()
    ORDER BY en.created_at DESC
    LIMIT 1;

    IF FOUND THEN
        RETURN;
    END IF;

    v_nonce_expiration := now() + p_ttl;

    IF v_nonce_expiration <= now() THEN
        RAISE EXCEPTION '400|Failed to calculate valid expiration time'
            USING ERRCODE = 'P0400';
    END IF;

    RETURN QUERY
    INSERT INTO enrollment_nonces (
        client_id,
        expires_at
    )
    VALUES (
        p_client_id,
        v_nonce_expiration
    )
    RETURNING
        enrollment_nonces.id,
        enrollment_nonces.nonce,
        enrollment_nonces.expires_at;

EXCEPTION
    WHEN foreign_key_violation THEN
        RAISE EXCEPTION '404|Client was deleted during enrollment initialization'
            USING ERRCODE = 'P0404';
    WHEN check_violation THEN
        RAISE EXCEPTION '400|Enrollment nonce expiration time validation failed'
            USING ERRCODE = 'P0400';
    WHEN unique_violation THEN
        RAISE EXCEPTION '409|Enrollment nonce creation failed due to a uniqueness conflict'
            USING ERRCODE = 'P0409';
END;
$$;


-- =============================================================================
-- FUNCTION: complete_enrollment
-- =============================================================================
-- Purpose:
--   Completes client enrollment by validating the nonce and storing the client's public key.
--
-- Parameters:
--   p_ip_address INET - IP address of the client completing enrollment.
--   p_client_id UUID - Identifier of the client.
--   p_enrollment_id UUID - Identifier of the enrollment_nonces record.
--   p_nonce UUID - One-time nonce that must match the stored enrollment nonce.
--   p_public_key TEXT - Client public key value used for future request validation.
--
-- Returns:
--   BOOLEAN
--   - TRUE if enrollment completed successfully.
--
-- Business Rules:
--   - All input parameters are required.
--   - The client must exist.
--   - The provided IP address must match the registered client IP.
--   - The client must not already be COMPLETED.
--   - The client must not be in FAILED state.
--   - The enrollment record must exist and belong to the client.
--   - The provided nonce must match exactly.
--   - The nonce must not have been used before.
--   - The nonce must not be expired.
--   - The public key must pass basic validation before being stored.
--   - The public key fingerprint must be unique.
--
-- Error Codes:
--   P0400 - Invalid input parameters, invalid public key format, or fingerprint calculation failure.
--   P0403 - Client IP mismatch.
--   P0404 - Client or enrollment record not found.
--   P0409 - Client already enrolled, nonce already used/expired, or key/client conflict.
--
-- Side Effects:
--   - Inserts a new row into enrollments.
--   - Updates enrollment_nonces.used_at.
--   - Updates clients.status to COMPLETED.
--   - Locks client and enrollment rows during validation.
--
-- Notes:
--   - This function finalizes the enrollment process and enables the client for authenticated operations.
--   - It assumes the public key format expected by the application is the same format used to calculate the stored fingerprint.
-- =============================================================================
CREATE OR REPLACE FUNCTION complete_enrollment(
    p_ip_address INET,
    p_client_id UUID,
    p_enrollment_id UUID,
    p_nonce UUID,
    p_public_key TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
DECLARE
    v_client_status client_status;
    v_stored_ip_address INET;
    v_nonce_row enrollment_nonces%ROWTYPE;
    v_public_key_fingerprint TEXT;
    v_decoded_key BYTEA;
BEGIN
    IF p_ip_address IS NULL THEN
        RAISE EXCEPTION '400|IP address cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_client_id IS NULL THEN
        RAISE EXCEPTION '400|Client ID cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_enrollment_id IS NULL THEN
        RAISE EXCEPTION '400|Enrollment ID cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_nonce IS NULL THEN
        RAISE EXCEPTION '400|Nonce cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_public_key IS NULL OR btrim(p_public_key) = '' THEN
        RAISE EXCEPTION '400|Public key cannot be NULL or empty'
            USING ERRCODE = 'P0400';
    END IF;

    SELECT
        status,
        ip_address
    INTO
        v_client_status,
        v_stored_ip_address
    FROM clients
    WHERE id = p_client_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION '404|Client not found'
            USING ERRCODE = 'P0404';
    END IF;

    IF v_stored_ip_address <> p_ip_address THEN
        RAISE EXCEPTION '403|Client IP mismatch'
            USING ERRCODE = 'P0403';
    END IF;

    IF v_client_status = 'COMPLETED' THEN
        RAISE EXCEPTION '409|Client is already enrolled'
            USING ERRCODE = 'P0409';
    END IF;

    IF v_client_status = 'FAILED' THEN
        RAISE EXCEPTION '409|Client enrollment has failed'
            USING ERRCODE = 'P0409';
    END IF;

    IF v_client_status = 'REVOKED' THEN
        RAISE EXCEPTION '409|Client has been revoked'
            USING ERRCODE = 'P0409';
    END IF;

    SELECT *
    INTO v_nonce_row
    FROM enrollment_nonces
    WHERE id = p_enrollment_id
      AND client_id = p_client_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION '404|Enrollment not found'
            USING ERRCODE = 'P0404';
    END IF;

    IF v_nonce_row.nonce <> p_nonce THEN
        RAISE EXCEPTION '400|Invalid nonce'
            USING ERRCODE = 'P0400';
    END IF;

    IF v_nonce_row.used_at IS NOT NULL THEN
        RAISE EXCEPTION '409|Nonce already used'
            USING ERRCODE = 'P0409';
    END IF;

    IF v_nonce_row.expires_at <= now() THEN
        RAISE EXCEPTION '409|Enrollment has expired'
            USING ERRCODE = 'P0409';
    END IF;

    BEGIN
        v_decoded_key := decode(p_public_key, 'base64');
    EXCEPTION
        WHEN OTHERS THEN
            RAISE EXCEPTION '400|Invalid base64 encoding in public key'
                USING ERRCODE = 'P0400';
    END;

    IF length(v_decoded_key) = 0 THEN
        RAISE EXCEPTION '400|Public key decodes to empty value'
            USING ERRCODE = 'P0400';
    END IF;

    v_public_key_fingerprint := encode(
        digest(v_decoded_key, 'sha256'),
        'hex'
    );

    IF v_public_key_fingerprint IS NULL OR v_public_key_fingerprint = '' THEN
        RAISE EXCEPTION '400|Public key fingerprint calculation resulted in empty value'
            USING ERRCODE = 'P0400';
    END IF;

    INSERT INTO enrollments (
        client_id,
        public_key,
        public_key_fingerprint
    )
    VALUES (
        p_client_id,
        p_public_key,
        v_public_key_fingerprint
    );

    UPDATE enrollment_nonces
    SET used_at = now()
    WHERE id = p_enrollment_id;

    UPDATE clients
    SET status = 'COMPLETED'
    WHERE id = p_client_id;

    RETURN TRUE;

EXCEPTION
    WHEN unique_violation THEN
        RAISE EXCEPTION '409|Enrollment conflict: this public key or client is already enrolled'
            USING ERRCODE = 'P0409';
    WHEN foreign_key_violation THEN
        RAISE EXCEPTION '404|Client no longer exists'
            USING ERRCODE = 'P0404';
    WHEN check_violation THEN
        RAISE EXCEPTION '400|Enrollment validation failed'
            USING ERRCODE = 'P0400';
END;
$$;



-- =============================================================================
-- FUNCTION: unenrollment
-- =============================================================================
-- Purpose:
--   Revokes an enrolled client without deleting historical records, closes its
--   active sessions, revokes its active refresh tokens, and marks the client as
--   REVOKED.
--
-- Parameters:
--   p_ip_address INET - IP address of the client being unenrolled.
--   p_client_id UUID - Identifier of the client to revoke.
--   p_user_agent TEXT - User agent associated with the request.
--   p_reason TEXT - Human-readable reason for the unenrollment operation.
--
-- Returns:
--   TABLE (
--     client_id UUID,
--     revoked_sessions_count INTEGER,
--     revoked_tokens_count INTEGER,
--     unenrolled_at TIMESTAMPTZ
--   )
--   - client_id: Identifier of the revoked client.
--   - revoked_sessions_count: Number of active sessions that were closed.
--   - revoked_tokens_count: Number of active refresh tokens that were revoked.
--   - unenrolled_at: Timestamp when the unenrollment operation completed.
--
-- Business Rules:
--   - The client must exist.
--   - The provided IP address must match the registered client IP.
--   - Only clients that are currently enrolled and active can be unenrolled.
--   - Clients in PENDING, FAILED, or already REVOKED state cannot be unenrolled.
--   - The enrollment record is preserved for audit and historical tracking.
--   - Active sessions for the client are closed.
--   - Active refresh tokens for the client are revoked.
--   - Pending unused enrollment nonces are invalidated.
--   - The client lifecycle state is updated to REVOKED.
--
-- Error Codes:
--   P0400 - Invalid input parameters.
--   P0403 - Client IP mismatch.
--   P0404 - Client not found or not enrolled.
--   P0409 - Client is already revoked or is in a conflicting lifecycle state.
--
-- Side Effects:
--   - Updates active refresh_tokens.status to REVOKED.
--   - Updates active sessions.status to CLOSED.
--   - Updates clients.status to REVOKED.
--   - Updates pending enrollment_nonces.used_at to invalidate unused nonces.
--   - Inserts audit events into refresh_token_events and session_events.
--
-- Notes:
--   - This function performs a logical revocation and does not delete rows from
--     enrollments or other historical tables.
--   - Audit events are generated only for rows actually changed during the
--     current execution.
--   - This operation is intended for administrative revocation, not for security
--     incidents; sessions are closed rather than compromised.
-- =============================================================================
CREATE OR REPLACE FUNCTION unenrollment(
    p_ip_address INET,
    p_client_id UUID,
    p_user_agent TEXT DEFAULT NULL,
    p_reason TEXT DEFAULT 'Client unenrolled manually'
)
RETURNS TABLE (
    client_id UUID,
    revoked_sessions_count INTEGER,
    revoked_tokens_count INTEGER,
    unenrolled_at TIMESTAMPTZ
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_now TIMESTAMPTZ := now();
    v_client_status client_status;
    v_stored_ip_address INET;
    v_has_enrollment BOOLEAN;
BEGIN
    -- Input validation
    IF p_ip_address IS NULL THEN
        RAISE EXCEPTION '400|IP address cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_client_id IS NULL THEN
        RAISE EXCEPTION '400|Client ID cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_reason IS NULL OR btrim(p_reason) = '' THEN
        RAISE EXCEPTION '400|Reason cannot be NULL or empty'
            USING ERRCODE = 'P0400';
    END IF;

    -- Lock client row and validate identity
    SELECT
        c.status,
        c.ip_address
    INTO
        v_client_status,
        v_stored_ip_address
    FROM clients c
    WHERE c.id = p_client_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION '404|Client not found'
            USING ERRCODE = 'P0404';
    END IF;

    IF v_stored_ip_address <> p_ip_address THEN
        RAISE EXCEPTION '403|Client IP mismatch'
            USING ERRCODE = 'P0403';
    END IF;

    IF v_client_status = 'PENDING' THEN
        RAISE EXCEPTION '409|Client is not enrolled yet'
            USING ERRCODE = 'P0409';
    END IF;

    IF v_client_status = 'FAILED' THEN
        RAISE EXCEPTION '409|Client enrollment has failed'
            USING ERRCODE = 'P0409';
    END IF;

    IF v_client_status = 'REVOKED' THEN
        RAISE EXCEPTION '409|Client is already revoked'
            USING ERRCODE = 'P0409';
    END IF;

    SELECT EXISTS (
        SELECT 1
        FROM enrollments e
        WHERE e.client_id = p_client_id
        FOR UPDATE
    )
    INTO v_has_enrollment;

    IF NOT v_has_enrollment THEN
        RAISE EXCEPTION '404|Client not enrolled'
            USING ERRCODE = 'P0404';
    END IF;

    RETURN QUERY
    WITH active_tokens AS (
        SELECT rt.id
        FROM refresh_tokens rt
        JOIN sessions s
            ON s.id = rt.session_id
        WHERE s.client_id = p_client_id
          AND rt.status = 'ACTIVE'
        FOR UPDATE OF rt, s
    ),
    revoked_tokens AS (
        UPDATE refresh_tokens rt
        SET status = 'REVOKED'
        WHERE rt.id IN (SELECT id FROM active_tokens)
        RETURNING rt.id
    ),
    token_audit AS (
        INSERT INTO refresh_token_events (
            refresh_token_id,
            event_type,
            user_agent,
            reason
        )
        SELECT
            rt.id,
            'REVOKED',
            p_user_agent,
            p_reason
        FROM revoked_tokens rt
        RETURNING refresh_token_id
    ),
    active_sessions AS (
        SELECT s.id
        FROM sessions s
        WHERE s.client_id = p_client_id
          AND s.status = 'ACTIVE'
        FOR UPDATE
    ),
    closed_sessions AS (
        UPDATE sessions s
        SET status = 'CLOSED'
        WHERE s.id IN (SELECT id FROM active_sessions)
        RETURNING s.id
    ),
    session_audit AS (
        INSERT INTO session_events (
            session_id,
            event_type,
            user_agent,
            reason
        )
        SELECT
            cs.id,
            'CLOSED',
            p_user_agent,
            p_reason
        FROM closed_sessions cs
        RETURNING session_id
    ),
    revoke_client AS (
        UPDATE clients
        SET status = 'REVOKED'
        WHERE id = p_client_id
        RETURNING id
    ),
    invalidate_nonces AS (
        UPDATE enrollment_nonces
        SET used_at = v_now
        WHERE client_id = p_client_id
          AND used_at IS NULL
        RETURNING id
    )
    SELECT
        p_client_id,
        (SELECT COUNT(*)::INTEGER FROM closed_sessions),
        (SELECT COUNT(*)::INTEGER FROM revoked_tokens),
        v_now;

EXCEPTION
    WHEN foreign_key_violation THEN
        RAISE EXCEPTION '404|Client or enrollment was removed during unenrollment'
            USING ERRCODE = 'P0404';
    WHEN check_violation THEN
        RAISE EXCEPTION '400|Invalid unenrollment parameters'
            USING ERRCODE = 'P0400';
    WHEN unique_violation THEN
        RAISE EXCEPTION '409|Unenrollment conflicted with an existing record state'
            USING ERRCODE = 'P0409';
END;
$$;

-- =============================================================================
-- FUNCTION: get_public_key
-- =============================================================================
-- Purpose:
--   Retrieves the public key associated with an enrolled and valid client.
--
-- Parameters:
--   p_client_id UUID - Identifier of the client requesting the public key.
--   p_ip_address INET - IP address of the client making the request.
--
-- Returns:
--   TEXT
--   - Public key stored during client enrollment.
--
-- Business Rules:
--   - The client ID is required.
--   - The IP address is required.
--   - The client must exist.
--   - The client must have a persisted enrollment record.
--   - The provided IP address must match the registered client IP.
--   - Clients in PENDING, FAILED, or REVOKED status cannot retrieve a public key.
--
-- Error Codes:
--   P0400 - Invalid input parameters.
--   P0403 - Client is not authorized to retrieve the public key or IP mismatch.
--   P0404 - Client not found or not enrolled.
--
-- Side Effects:
--   - None. This function only reads client enrollment data.
--
-- Notes:
--   - The public key is stored in enrollments.public_key.
--   - The function validates the client through clients and enrollments.
--   - This function should be used when a public key must be resolved from a client ID
--     without trusting the client ID alone.
-- =============================================================================
CREATE OR REPLACE FUNCTION get_public_key(
    p_client_id UUID,
    p_ip_address INET
) RETURNS TEXT
LANGUAGE plpgsql
AS $$
DECLARE
    v_public_key TEXT;
    v_client_status client_status;
    v_client_ip_address INET;
BEGIN
    IF p_client_id IS NULL THEN
        RAISE EXCEPTION '400|Client ID cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_ip_address IS NULL THEN
        RAISE EXCEPTION '400|IP address cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    SELECT
        e.public_key,
        c.status,
        c.ip_address
    INTO
        v_public_key,
        v_client_status,
        v_client_ip_address
    FROM clients c
    JOIN enrollments e
        ON e.client_id = c.id
    WHERE c.id = p_client_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION '404|Client not found or not enrolled'
            USING ERRCODE = 'P0404';
    END IF;

    IF v_client_status = 'PENDING' THEN
        RAISE EXCEPTION '403|Client is not enrolled yet'
            USING ERRCODE = 'P0403';
    END IF;

    IF v_client_status = 'FAILED' THEN
        RAISE EXCEPTION '403|Client enrollment has failed'
            USING ERRCODE = 'P0403';
    END IF;

    IF v_client_status = 'REVOKED' THEN
        RAISE EXCEPTION '403|Client has been revoked'
            USING ERRCODE = 'P0403';
    END IF;

    IF v_client_ip_address <> p_ip_address THEN
        RAISE EXCEPTION '403|Client IP mismatch'
            USING ERRCODE = 'P0403';
    END IF;

    RETURN v_public_key;
END;
$$;

-- =============================================================================
-- FUNCTION: save_request
-- =============================================================================
-- Purpose:
--   Inserts a client request linked to a valid enrolled client.
--
-- Parameters:
--   p_request_id UUID - Unique identifier of the request.
--   p_client_id UUID - Identifier of the enrolled client.
--   p_ip_address INET - IP address of the client making the request.
--   p_request_timestamp TIMESTAMPTZ - Timestamp reported for the request.
--
-- Returns:
--   BOOLEAN
--   - TRUE when the request is inserted successfully.
--
-- Business Rules:
--   - The request ID is required.
--   - The client ID is required.
--   - The IP address is required.
--   - The request timestamp is required.
--   - The client must exist.
--   - The client must have a persisted enrollment record.
--   - The provided IP address must match the registered client IP.
--   - Clients in PENDING, FAILED, or REVOKED status cannot create requests.
--   - The request ID must be unique.
--
-- Error Codes:
--   P0400 - Invalid input parameters.
--   P0403 - Client is not authorized to create requests or IP mismatch.
--   P0404 - Client not found or not enrolled.
--   P0409 - Request already exists.
--
-- Side Effects:
--   - Inserts one row into client_requests.
-- =============================================================================
CREATE OR REPLACE FUNCTION save_request(
    p_request_id TEXT,
    p_client_id UUID,
    p_ip_address INET,
    p_request_timestamp TIMESTAMPTZ
) RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
DECLARE
    v_client_ip_address INET;
    v_client_status client_status;
    v_constraint_name TEXT;
BEGIN
    IF p_request_id IS NULL OR btrim(p_request_id) = '' THEN
        RAISE EXCEPTION '400|Request ID cannot be NULL or empty'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_client_id IS NULL THEN
        RAISE EXCEPTION '400|Client ID cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_ip_address IS NULL THEN
        RAISE EXCEPTION '400|IP address cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_request_timestamp IS NULL THEN
        RAISE EXCEPTION '400|Request timestamp cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    SELECT
        c.ip_address,
        c.status
    INTO
        v_client_ip_address,
        v_client_status
    FROM clients c
    JOIN enrollments e
        ON e.client_id = c.id
    WHERE c.id = p_client_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION '404|Client not found or not enrolled'
            USING ERRCODE = 'P0404';
    END IF;

    IF v_client_status = 'PENDING' THEN
        RAISE EXCEPTION '403|Client is not enrolled yet'
            USING ERRCODE = 'P0403';
    END IF;

    IF v_client_status = 'FAILED' THEN
        RAISE EXCEPTION '403|Client enrollment has failed'
            USING ERRCODE = 'P0403';
    END IF;

    IF v_client_status = 'REVOKED' THEN
        RAISE EXCEPTION '403|Client has been revoked'
            USING ERRCODE = 'P0403';
    END IF;

    IF v_client_ip_address <> p_ip_address THEN
        RAISE EXCEPTION '403|Client IP mismatch'
            USING ERRCODE = 'P0403';
    END IF;

    INSERT INTO client_requests (
        request_id,
        client_id,
        request_timestamp
    )
    VALUES (
        p_request_id,
        p_client_id,
        p_request_timestamp
    );

    RETURN TRUE;

EXCEPTION
    WHEN unique_violation THEN
        GET STACKED DIAGNOSTICS v_constraint_name = CONSTRAINT_NAME;

        IF v_constraint_name = 'uq_client_requests_client_id_request_timestamp' THEN
            RAISE EXCEPTION '409|Invalid request'
                USING ERRCODE = 'P0409';
        END IF;

        IF v_constraint_name = 'client_requests_pkey' THEN
            RAISE EXCEPTION '409|Request ID already exists'
                USING ERRCODE = 'P0409';
        END IF;

        RAISE EXCEPTION '409|Client request conflict'
            USING ERRCODE = 'P0409';
END;
$$;
