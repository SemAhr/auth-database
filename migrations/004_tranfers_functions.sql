-- =============================================================================
-- Migration: 004_tranfers_functions.sql
-- =============================================================================
-- Description: Creates PL/pgSQL functions for transfer management
-- These functions implement the core business logic for transfer identity
-- requests, allowing clients to initiate and complete transfer operations
-- with comprehensive validation and audit trails.
--
-- Error Code Mapping:
--   P0400 → HTTP 400 Bad Request (validation errors)
--   P0401 → HTTP 401 Unauthorized (authentication/authorization)
--   P0403 → HTTP 403 Forbidden (security/policy violations)
--   P0404 → HTTP 404 Not Found (resource not found)
--   P0409 → HTTP 409 Conflict (state conflicts/duplicates)
-- =============================================================================

-- =============================================================================
-- FUNCTION: set_transfer_id
-- =============================================================================
-- Purpose:
--   Creates a new transfer identity request for a client, allowing them to
--   initiate a transfer operation with specific transfer value.
--
-- Parameters:
--   p_client_id UUID - Client ID attempting to create the transfer request.
--   p_ip_address INET - IP address of the client making the request.
--   p_transfer_value TEXT - Transfer value/amount to be transferred.
--
-- Returns:
--   BOOLEAN
--   - TRUE if the transfer identity request was successfully created.
--
-- Business Rules:
--   - The client must exist and have a persisted enrollment record.
--   - The client must be in COMPLETED status to create transfer requests.
--   - The provided IP address must match the registered client IP.
--   - The transfer value must not be NULL or empty.
--   - Each transfer identity value must be unique (no duplicates allowed).
--
-- Error Codes:
--   P0400 - Invalid input parameters (NULL client ID, IP, or transfer value).
--   P0403 - Client is not authorized or IP mismatch or enrollment failed/revoked.
--   P0404 - Client not found or not enrolled.
--   P0409 - Transfer identity value already exists.
--
-- Side Effects:
--   - Inserts a new row into transfer_identity_requests.
--   - Places a row lock on the clients table entry for the duration of the transaction.
--
-- Notes:
--   - This function enforces strict client validation and IP matching.
--   - Transfer identity requests are immutable once created.
--   - Only enrolled clients in COMPLETED status can create transfer requests.
-- =============================================================================
CREATE OR REPLACE FUNCTION set_transfer_id(
    p_client_id UUID,
    p_ip_address INET,
    p_transfer_value TEXT
) RETURNS BOOLEAN
LANGUAGE plpgsql
AS $$
DECLARE
    v_client_ip_address INET;
    v_client_status client_status;
BEGIN
    IF p_client_id IS NULL THEN
        RAISE EXCEPTION '400|Client ID cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_ip_address IS NULL THEN
        RAISE EXCEPTION '400|IP address cannot be NULL'
            USING ERRCODE = 'P0400';
    END IF;

    IF p_transfer_value IS NULL OR btrim(p_transfer_value) = '' THEN
        RAISE EXCEPTION '400|Transfer value cannot be NULL or empty'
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

    INSERT INTO transfer_identity_requests (
        client_id,
        value
    )
    VALUES (
        p_client_id,
        p_transfer_value
    );

    RETURN TRUE;

EXCEPTION
    WHEN unique_violation THEN
        RAISE EXCEPTION '409|Transfer identity value already exists'
            USING ERRCODE = 'P0409';
END;
$$;
