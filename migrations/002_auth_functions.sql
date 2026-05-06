-- =============================================================================
-- Migration: 002_auth_functions.sql
-- =============================================================================
-- Description: Creates PL/pgSQL functions for session and token management
-- These functions implement the core business logic for authentication,
-- including session creation, token rotation, session closure, and security
-- breach handling with comprehensive audit trails.
--
-- Error Code Mapping:
--   P0400 → HTTP 400 Bad Request (validation errors)
--   P0401 → HTTP 401 Unauthorized (authentication/authorization)
--   P0403 → HTTP 403 Forbidden (security/policy violations)
--   P0404 → HTTP 404 Not Found (resource not found)
--   P0409 → HTTP 409 Conflict (state conflicts/duplicates)
-- =============================================================================

-- =============================================================================
-- FUNCTION: create_session
-- =============================================================================
-- Purpose:
--   Creates a new authenticated session for a user on a specific client and
--   issues its initial refresh token.
--
-- Parameters:
--   p_client_id UUID - Client attempting to create the session.
--   p_ip_address INET - IP address of the client making the request.
--   p_username TEXT - Username of the user being authenticated.
--   p_session_ttl INTERVAL - Absolute lifetime of the session.
--   p_token_hash TEXT - Hash of the initial refresh token.
--   p_user_agent TEXT - User agent associated with the request.
--   p_idle_timeout INTERVAL - Optional inactivity timeout for the session.
--
-- Returns:
--   TABLE (
--     session_id UUID,
--     refresh_token_id UUID,
--     created_at TIMESTAMPTZ,
--     expires_at TIMESTAMPTZ
--   )
--   - session_id: Identifier of the created session.
--   - refresh_token_id: Identifier of the initial refresh token.
--   - created_at: Timestamp when the session was created.
--   - expires_at: Absolute expiration timestamp of the session.
--
-- Business Rules:
--   - The client must exist and have a persisted enrollment record.
--   - The client must be in COMPLETED status to authenticate users.
--   - The provided IP address must match the registered client IP.
--   - Only one active session per username is allowed.
--   - Only one active session per client is allowed.
--   - If conflicting sessions already exist, stale ones may be expired first.
--   - If any conflicting session is still alive, session creation is blocked.
--
-- Error Codes:
--   P0400 - Invalid input parameters.
--   P0403 - Client is not authorized to create sessions or IP mismatch.
--   P0404 - Client not found or not enrolled.
--   P0409 - An active conflicting session already exists or a uniqueness conflict occurred.
--
-- Side Effects:
--   - Inserts a new row into sessions.
--   - Inserts a new row into refresh_tokens.
--   - May update conflicting sessions to EXPIRED.
--   - Inserts audit records into session_events and refresh_token_events.
--
-- Notes:
--   - This function enforces strict session isolation by username and by client.
--   - Session and token creation happen in the same transaction.
--   - Clients in PENDING, FAILED, or REVOKED status cannot create sessions.
-- =============================================================================
CREATE OR REPLACE FUNCTION create_session(
    p_client_id UUID,
    p_ip_address INET,
    p_username TEXT,
    p_session_ttl INTERVAL,
    p_token_hash TEXT,
    p_user_agent TEXT,
    p_idle_timeout INTERVAL DEFAULT NULL
)
RETURNS TABLE (
    session_id UUID,
    refresh_token_id UUID,
    created_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_client_ip_address INET;
    v_client_status client_status;
    v_new_session_id UUID;
    v_new_token_id UUID;
    v_now TIMESTAMPTZ := now();
    v_expires_at TIMESTAMPTZ;
    v_effective_idle_timeout INTERVAL;
    v_live_conflict_count INTEGER;
BEGIN
    IF p_username IS NULL OR btrim(p_username) = '' THEN
        RAISE EXCEPTION '400|Username cannot be NULL or empty'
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

    IF p_session_ttl IS NULL THEN
        RAISE EXCEPTION '400|Session TTL cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_session_ttl <= INTERVAL '0 seconds' THEN
        RAISE EXCEPTION '400|Session TTL must be a positive interval'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_token_hash IS NULL OR btrim(p_token_hash) = '' THEN
        RAISE EXCEPTION '400|Token hash cannot be NULL or empty'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_user_agent IS NULL THEN
        RAISE EXCEPTION '400|User agent cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_idle_timeout IS NOT NULL AND p_idle_timeout <= INTERVAL '0 seconds' THEN
        RAISE EXCEPTION '400|Idle timeout must be a positive interval'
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
    WHERE c.id = p_client_id
    FOR UPDATE OF c;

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

    v_expires_at := v_now + p_session_ttl;
    v_effective_idle_timeout := COALESCE(p_idle_timeout, INTERVAL '3 minutes');

    PERFORM 1
    FROM sessions s
    WHERE s.status = 'ACTIVE'
      AND (
            s.username = p_username
            OR s.client_id = p_client_id
          )
    FOR UPDATE;

    WITH expired_sessions AS (
        UPDATE sessions s
        SET status = 'EXPIRED'
        WHERE s.status = 'ACTIVE'
          AND (
                s.username = p_username
                OR s.client_id = p_client_id
              )
          AND (
                v_now > s.expires_at
                OR v_now > (s.last_activity_at + s.idle_timeout)
              )
        RETURNING s.id
    )
    INSERT INTO session_events (
        session_id,
        event_type,
        user_agent,
        reason
    )
    SELECT
        es.id,
        'EXPIRED',
        p_user_agent,
        'Session expired during new session creation conflict resolution'
    FROM expired_sessions es;

    SELECT COUNT(*)::INTEGER
    INTO v_live_conflict_count
    FROM sessions s
    WHERE s.status = 'ACTIVE'
      AND (
            s.username = p_username
            OR s.client_id = p_client_id
          );

    IF v_live_conflict_count > 0 THEN
        RAISE EXCEPTION '409|An active session already exists for this user or client'
            USING ERRCODE = 'P0409';
    END IF;

    INSERT INTO sessions (
        username,
        client_id,
        expires_at,
        last_activity_at,
        idle_timeout
    )
    VALUES (
        p_username,
        p_client_id,
        v_expires_at,
        v_now,
        v_effective_idle_timeout
    )
    RETURNING sessions.id INTO v_new_session_id;

    INSERT INTO refresh_tokens (
        session_id,
        token_hash,
        expires_at,
        status
    )
    VALUES (
        v_new_session_id,
        p_token_hash,
        v_expires_at,
        'ACTIVE'
    )
    RETURNING refresh_tokens.id INTO v_new_token_id;

    INSERT INTO session_events (
        session_id,
        event_type,
        user_agent,
        reason
    )
    VALUES (
        v_new_session_id,
        'CREATED',
        p_user_agent,
        'Session created on login'
    );

    INSERT INTO session_events (
        session_id,
        event_type,
        user_agent,
        reason
    )
    VALUES (
        v_new_session_id,
        'SEEN',
        p_user_agent,
        'Initial authentication successful'
    );

    INSERT INTO refresh_token_events (
        refresh_token_id,
        event_type,
        user_agent,
        reason
    )
    VALUES (
        v_new_token_id,
        'ISSUED',
        p_user_agent,
        'Initial token issued on login'
    );

    RETURN QUERY
    SELECT
        v_new_session_id,
        v_new_token_id,
        v_now,
        v_expires_at;

EXCEPTION
    WHEN unique_violation THEN
        RAISE EXCEPTION '409|Session or token creation conflicted with an existing active record'
            USING ERRCODE = 'P0409';
    WHEN foreign_key_violation THEN
        RAISE EXCEPTION '404|Client was deleted before session creation completed'
            USING ERRCODE = 'P0404';
    WHEN check_violation THEN
        RAISE EXCEPTION '400|Invalid session parameters'
            USING ERRCODE = 'P0400';
END;
$$;


-- =============================================================================
-- FUNCTION: rotate_refresh_token
-- =============================================================================
-- Purpose:
--   Replaces an active refresh token with a new one for a live session.
--
-- Parameters:
--   p_ip_address INET - IP address of the client making the rotation request.
--   p_client_id UUID - Client attempting the rotation.
--   p_old_token_hash TEXT - Hash of the current refresh token.
--   p_new_token_hash TEXT - Hash of the new refresh token.
--   p_user_agent TEXT - User agent associated with the request.
--
-- Returns:
--   TABLE (
--     session_id UUID,
--     new_token_id UUID,
--     username TEXT,
--     token_count INTEGER
--   )
--   - session_id: Identifier of the session that owns the token.
--   - new_token_id: Identifier of the newly issued refresh token.
--   - username: Username associated with the session.
--   - token_count: Number of active tokens for the session after rotation.
--
-- Business Rules:
--   - The old token must exist and be ACTIVE.
--   - The new token hash must differ from the old token hash.
--   - The client must exist, remain enrolled, and be in COMPLETED status.
--   - The provided IP address must match the registered client IP.
--   - The token being rotated must belong to the requesting client.
--   - Reuse of a REPLACED token compromises the session.
--   - A client ID mismatch compromises the session.
--   - An IP mismatch compromises the session after ownership has been confirmed.
--   - If the client has been revoked, the linked session is closed instead of compromised.
--   - Rotation is rejected if the session is expired or inactive.
--
-- Error Codes:
--   P0400 - Invalid input parameters.
--   P0401 - Invalid or revoked refresh token.
--   P0403 - Client not authorized, client mismatch, or IP mismatch.
--   P0404 - Client not found or not enrolled.
--   P0409 - Reuse detected or session no longer active.
--
-- Side Effects:
--   - May close the session if the client has been revoked.
--   - May compromise the session on security breaches such as token reuse,
--     client mismatch, or IP mismatch.
--   - Marks the old token as REPLACED.
--   - Inserts a new ACTIVE refresh token.
--   - Updates sessions.last_activity_at.
--   - Inserts token and session audit events.
--
-- Notes:
--   - Token and session rows are locked before applying security decisions.
--   - The function avoids acting on unrelated sessions before token ownership
--     is validated against the requesting client.
--   - Administrative revocation is treated differently from a security incident:
--     revoked clients cause session closure, while suspicious mismatches cause
--     session compromise.
-- =============================================================================
CREATE OR REPLACE FUNCTION rotate_refresh_token(
    p_ip_address INET,
    p_client_id UUID,
    p_old_token_hash TEXT,
    p_new_token_hash TEXT,
    p_user_agent TEXT
)
RETURNS TABLE (
    session_id UUID,
    new_token_id UUID,
    username TEXT,
    token_count INTEGER
)
LANGUAGE plpgsql
AS $$
DECLARE
    v_client_ip_address INET;
    v_client_status client_status;
    v_session_id UUID;
    v_old_token_id UUID;
    v_old_token_status refresh_token_status;
    v_session_status session_status;
    v_session_expires_at TIMESTAMPTZ;
    v_session_last_activity_at TIMESTAMPTZ;
    v_session_idle_timeout INTERVAL;
    v_session_client_id UUID;
    v_username TEXT;
    v_now TIMESTAMPTZ := now();
    v_new_token_id UUID;
    v_token_count INTEGER;
    v_session_is_live BOOLEAN;
BEGIN
    IF p_old_token_hash IS NULL OR btrim(p_old_token_hash) = '' THEN
        RAISE EXCEPTION '400|Old token hash cannot be NULL or empty'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_new_token_hash IS NULL OR btrim(p_new_token_hash) = '' THEN
        RAISE EXCEPTION '400|New token hash cannot be NULL or empty'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_old_token_hash = p_new_token_hash THEN
        RAISE EXCEPTION '400|New token hash cannot be identical to old token hash'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_client_id IS NULL THEN
        RAISE EXCEPTION '400|Client ID cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_user_agent IS NULL THEN
        RAISE EXCEPTION '400|User agent cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_ip_address IS NULL THEN
        RAISE EXCEPTION '400|IP address cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    SELECT
        rt.id,
        rt.session_id,
        rt.status,
        s.status,
        s.expires_at,
        s.last_activity_at,
        s.idle_timeout,
        s.client_id,
        s.username
    INTO
        v_old_token_id,
        v_session_id,
        v_old_token_status,
        v_session_status,
        v_session_expires_at,
        v_session_last_activity_at,
        v_session_idle_timeout,
        v_session_client_id,
        v_username
    FROM refresh_tokens rt
    JOIN sessions s
        ON s.id = rt.session_id
    WHERE rt.token_hash = p_old_token_hash
    FOR UPDATE OF rt, s;

    IF v_old_token_id IS NULL THEN
        RAISE EXCEPTION '401|Invalid or revoked refresh token'
            USING ERRCODE = 'P0401';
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
    WHERE c.id = p_client_id
    FOR UPDATE OF c;

    IF NOT FOUND THEN
        IF v_session_client_id IS NOT DISTINCT FROM p_client_id THEN
            PERFORM compromise_session(
                v_session_id,
                p_user_agent,
                'Invalid client ID during token rotation'
            );
        END IF;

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
        IF v_session_client_id = p_client_id THEN
            PERFORM close_session(
                v_session_id,
                p_user_agent,
                'Session closed because client has been revoked'
            );
        END IF;

        RAISE EXCEPTION '403|Client has been revoked'
            USING ERRCODE = 'P0403';
    END IF;

    IF v_session_client_id IS DISTINCT FROM p_client_id THEN
        PERFORM compromise_session(
            v_session_id,
            p_user_agent,
            'Client ID mismatch during token rotation'
        );

        RAISE EXCEPTION '403|Client ID mismatch - session compromised'
            USING ERRCODE = 'P0403';
    END IF;

    IF v_client_ip_address <> p_ip_address THEN
        PERFORM compromise_session(
            v_session_id,
            p_user_agent,
            'Client IP mismatch during token rotation'
        );

        RAISE EXCEPTION '403|Client IP mismatch'
            USING ERRCODE = 'P0403';
    END IF;

    IF v_old_token_status = 'REPLACED' THEN
        PERFORM compromise_session(
            v_session_id,
            p_user_agent,
            'Refresh token reuse detected'
        );

        RAISE EXCEPTION '409|Token has already been used - session compromised'
            USING ERRCODE = 'P0409';
    END IF;

    IF v_old_token_status <> 'ACTIVE' THEN
        RAISE EXCEPTION '401|Invalid or revoked refresh token'
            USING ERRCODE = 'P0401';
    END IF;

    v_session_is_live :=
        v_session_status = 'ACTIVE'
        AND v_now <= v_session_expires_at
        AND v_now <= (v_session_last_activity_at + v_session_idle_timeout);

    IF NOT v_session_is_live THEN
        UPDATE refresh_tokens rt
        SET status = 'REVOKED'
        WHERE rt.id = v_old_token_id
          AND rt.status = 'ACTIVE';

        UPDATE sessions s
        SET status = 'EXPIRED'
        WHERE s.id = v_session_id
          AND s.status = 'ACTIVE';

        INSERT INTO session_events (
            session_id,
            event_type,
            user_agent,
            reason
        )
        VALUES (
            v_session_id,
            'EXPIRED',
            p_user_agent,
            'Session expired during refresh token rotation'
        );

        INSERT INTO refresh_token_events (
            refresh_token_id,
            event_type,
            user_agent,
            reason
        )
        VALUES (
            v_old_token_id,
            'REVOKED',
            p_user_agent,
            'Refresh token revoked because session was no longer active'
        );

        RAISE EXCEPTION '409|Session is no longer active (expired or idle timeout)'
            USING ERRCODE = 'P0409';
    END IF;

    UPDATE refresh_tokens rt
    SET status = 'REPLACED'
    WHERE rt.id = v_old_token_id;

    INSERT INTO refresh_tokens (
        session_id,
        token_hash,
        expires_at,
        status
    )
    VALUES (
        v_session_id,
        p_new_token_hash,
        v_session_expires_at,
        'ACTIVE'
    )
    RETURNING refresh_tokens.id INTO v_new_token_id;

    UPDATE refresh_tokens rt
    SET replaced_by_token_id = v_new_token_id
    WHERE rt.id = v_old_token_id;

    UPDATE sessions s
    SET last_activity_at = v_now
    WHERE s.id = v_session_id;

    INSERT INTO refresh_token_events (
        refresh_token_id,
        event_type,
        user_agent,
        reason
    )
    VALUES (
        v_old_token_id,
        'USED',
        p_user_agent,
        'Refresh token used successfully for rotation'
    );

    INSERT INTO refresh_token_events (
        refresh_token_id,
        event_type,
        user_agent,
        reason
    )
    VALUES (
        v_old_token_id,
        'REPLACED',
        p_user_agent,
        'Refresh token replaced during rotation'
    );

    INSERT INTO refresh_token_events (
        refresh_token_id,
        event_type,
        user_agent,
        reason
    )
    VALUES (
        v_new_token_id,
        'ISSUED',
        p_user_agent,
        'New refresh token issued via rotation'
    );

    INSERT INTO session_events (
        session_id,
        event_type,
        user_agent,
        reason
    )
    VALUES (
        v_session_id,
        'SEEN',
        p_user_agent,
        'Session activity updated after successful token rotation'
    );

    SELECT COUNT(*)::INTEGER
    INTO v_token_count
    FROM refresh_tokens rt
    WHERE rt.session_id = v_session_id
      AND rt.status = 'ACTIVE';

    RETURN QUERY
    SELECT
        v_session_id,
        v_new_token_id,
        v_username,
        v_token_count;

EXCEPTION
    WHEN unique_violation THEN
        RAISE EXCEPTION '409|Token hash already in use or active token conflict detected'
            USING ERRCODE = 'P0409';
    WHEN foreign_key_violation THEN
        RAISE EXCEPTION '404|Session or token was removed during rotation'
            USING ERRCODE = 'P0404';
    WHEN check_violation THEN
        RAISE EXCEPTION '400|Invalid token or session parameters'
            USING ERRCODE = 'P0400';
END;
$$;


-- =============================================================================
-- =============================================================================
-- FUNCTION: close_session
-- =============================================================================
-- Purpose:
--   Closes an active session and revokes its active refresh tokens.
--
-- Parameters:
--   p_session_id UUID - Session to close.
--   p_user_agent TEXT - User agent associated with the request.
--   p_reason TEXT - Human-readable reason for closing the session.
--
-- Returns:
--   BOOLEAN
--   - TRUE if the session was ACTIVE and was closed successfully.
--   - FALSE if the session did not exist or was no longer ACTIVE.
--
-- Business Rules:
--   - Only ACTIVE sessions can transition to CLOSED.
--   - Only ACTIVE refresh tokens linked to the session are transitioned to REVOKED.
--   - If the session is already CLOSED, EXPIRED, or COMPROMISED, no state change is applied.
--   - The function is effectively idempotent from a caller perspective.
--
-- Error Codes:
--   P0400 - Invalid input parameters.
--   P0404 - Related records disappeared during execution.
--
-- Side Effects:
--   - Updates sessions.status to CLOSED.
--   - Updates active refresh_tokens.status to REVOKED.
--   - Inserts an audit event into session_events.
--   - Inserts audit events into refresh_token_events only for tokens changed in
--     the current execution.
--
-- Notes:
--   - The session row is locked before attempting the transition.
--   - Token audit records are generated only for rows actually revoked by this call.
--   - This function is intended for administrative or normal lifecycle closure,
--     such as logout or revocation-by-policy, not for security compromise events.
-- =============================================================================
CREATE OR REPLACE FUNCTION close_session(
    p_session_id UUID,
    p_user_agent TEXT,
    p_reason TEXT DEFAULT 'User logged out'
)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
DECLARE
    v_session_was_closed BOOLEAN;
BEGIN
    -- Input validation
    IF p_session_id IS NULL THEN
        RAISE EXCEPTION '400|Session ID cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_user_agent IS NULL THEN
        RAISE EXCEPTION '400|User agent cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_reason IS NULL OR btrim(p_reason) = '' THEN
        RAISE EXCEPTION '400|Reason cannot be NULL or empty'
            USING ERRCODE = 'P0400';
    END IF;

    -- Lock the target session row if it exists
    PERFORM 1
    FROM sessions
    WHERE id = p_session_id
    FOR UPDATE;

    -- Try to close only if it is currently ACTIVE
    UPDATE sessions
    SET status = 'CLOSED'
    WHERE id = p_session_id
      AND status = 'ACTIVE';

    v_session_was_closed := FOUND;

    -- If it was not active (already closed, expired, compromised, or missing), return FALSE
    IF NOT v_session_was_closed THEN
        RETURN FALSE;
    END IF;

    -- Revoke only active refresh tokens linked to the session and audit only those rows
    WITH revoked_tokens AS (
        UPDATE refresh_tokens
        SET status = 'REVOKED'
        WHERE session_id = p_session_id
          AND status = 'ACTIVE'
        RETURNING id
    )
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
    FROM revoked_tokens rt;

    -- Audit session closure
    INSERT INTO session_events (
        session_id,
        event_type,
        user_agent,
        reason
    )
    VALUES (
        p_session_id,
        'CLOSED',
        p_user_agent,
        p_reason
    );

    RETURN TRUE;

EXCEPTION
    WHEN foreign_key_violation THEN
        RAISE EXCEPTION '404|Session or token no longer exists'
            USING ERRCODE = 'P0404';
    WHEN check_violation THEN
        RAISE EXCEPTION '400|Invalid session closure parameters'
            USING ERRCODE = 'P0400';
END;
$$;


-- =============================================================================
-- FUNCTION: compromise_session
-- =============================================================================
-- Purpose:
--   Marks an active session as compromised and invalidates its active refresh tokens.
--
-- Parameters:
--   p_session_id UUID - Session to mark as compromised.
--   p_user_agent TEXT - User agent associated with the security event.
--   p_reason TEXT - Human-readable reason explaining why the session was compromised.
--
-- Returns:
--   BOOLEAN
--   - TRUE if the session was ACTIVE and was marked as compromised.
--   - FALSE if the session did not exist or was no longer ACTIVE.
--
-- Business Rules:
--   - Only ACTIVE sessions can transition to COMPROMISED.
--   - Only ACTIVE refresh tokens linked to the session are transitioned to COMPROMISED.
--   - If the session is already CLOSED, EXPIRED, or COMPROMISED, no state change is applied.
--   - The function is effectively idempotent from a caller perspective.
--
-- Error Codes:
--   P0400 - Invalid input parameters.
--   P0404 - Related records disappeared during execution.
--
-- Side Effects:
--   - Updates sessions.status to COMPROMISED.
--   - Updates active refresh_tokens.status to COMPROMISED.
--   - Inserts an audit event into session_events.
--   - Inserts audit events into refresh_token_events only for tokens changed in
--     the current execution.
--
-- Notes:
--   - This function is intended for security incidents such as token reuse,
--     client mismatch, or suspicious session behavior.
--   - The session row is locked before attempting the transition.
--   - Token audit records are generated only for rows actually compromised by this call.
-- =============================================================================
CREATE OR REPLACE FUNCTION compromise_session(
    p_session_id UUID,
    p_user_agent TEXT,
    p_reason TEXT
)
RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
DECLARE
    v_session_was_compromised BOOLEAN;
BEGIN
    -- Input validation
    IF p_session_id IS NULL THEN
        RAISE EXCEPTION '400|Session ID cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_user_agent IS NULL THEN
        RAISE EXCEPTION '400|User agent cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_reason IS NULL OR btrim(p_reason) = '' THEN
        RAISE EXCEPTION '400|Reason cannot be NULL or empty'
            USING ERRCODE = 'P0400';
    END IF;

    -- Lock session row if it exists
    PERFORM 1
    FROM sessions
    WHERE id = p_session_id
    FOR UPDATE;

    -- Compromise only active sessions
    UPDATE sessions
    SET status = 'COMPROMISED'
    WHERE id = p_session_id
      AND status = 'ACTIVE';

    v_session_was_compromised := FOUND;

    IF NOT v_session_was_compromised THEN
        RETURN FALSE;
    END IF;

    -- Mark only active tokens for the session as compromised and audit only those rows
    WITH compromised_tokens AS (
        UPDATE refresh_tokens
        SET status = 'COMPROMISED'
        WHERE session_id = p_session_id
          AND status = 'ACTIVE'
        RETURNING id
    )
    INSERT INTO refresh_token_events (
        refresh_token_id,
        event_type,
        user_agent,
        reason
    )
    SELECT
        rt.id,
        'COMPROMISED',
        p_user_agent,
        p_reason
    FROM compromised_tokens rt;

    -- Audit compromised session
    INSERT INTO session_events (
        session_id,
        event_type,
        user_agent,
        reason
    )
    VALUES (
        p_session_id,
        'COMPROMISED',
        p_user_agent,
        p_reason
    );

    RETURN TRUE;

EXCEPTION
    WHEN foreign_key_violation THEN
        RAISE EXCEPTION '404|Session no longer exists'
            USING ERRCODE = 'P0404';
    WHEN check_violation THEN
        RAISE EXCEPTION '400|Invalid compromise parameters'
            USING ERRCODE = 'P0400';
END;
$$;
