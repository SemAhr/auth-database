-- =============================================================================
-- Migration: 001_initial_schema.sql
-- =============================================================================
-- Description: Creates the initial database schema for the authentication system
-- This includes tables for clients, enrollment, sessions, and token management
-- with comprehensive audit trails through event logging.
-- =============================================================================

-- Enable pgcrypto extension for UUID generation
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- =============================================================================
-- ENUM TYPES
-- =============================================================================

-- Client enrollment status
-- PENDING: Client is awaiting enrollment completion
-- COMPLETED: Client has successfully completed enrollment
-- FAILED: Client enrollment failed
-- REVOKED: Client enrollment has been revoked
CREATE TYPE client_status AS ENUM ('PENDING', 'COMPLETED', 'FAILED', 'REVOKED');

-- Session status - represents the current state of a user session
-- ACTIVE: Session is currently valid and can be used
-- CLOSED: Session has been explicitly closed by user or admin
-- COMPROMISED: Session has been marked as compromised due to security concerns
-- EXPIRED: Session has exceeded its expiration time or idle timeout
CREATE TYPE session_status AS ENUM ('ACTIVE', 'CLOSED', 'COMPROMISED', 'EXPIRED');

-- Refresh token status - represents the lifecycle state of a refresh token
-- ACTIVE: Token is valid and can be used to obtain new access tokens
-- REVOKED: Token has been explicitly revoked and cannot be used
-- COMPROMISED: Token has been marked as compromised
-- REPLACED: Token has been replaced by a newer token (token rotation)
CREATE TYPE refresh_token_status AS ENUM ('ACTIVE', 'REVOKED', 'COMPROMISED', 'REPLACED');

-- Session event types - audit trail events for session lifecycle
-- CREATED: Session was initially created
-- SEEN: Session was accessed (token use, refresh, etc.)
-- CLOSED: Session was closed (logout)
-- EXPIRED: Session expired due to time or idle timeout
-- COMPROMISED: Session was marked as compromised
CREATE TYPE session_event_type AS ENUM ('CREATED', 'SEEN', 'CLOSED', 'EXPIRED', 'COMPROMISED');

-- Refresh token event types - audit trail events for token lifecycle
-- ISSUED: New refresh token was issued
-- USED: Refresh token was used to obtain new access token
-- REVOKED: Token was explicitly revoked
-- COMPROMISED: Token was marked as compromised
-- REPLACED: Token was replaced during rotation
CREATE TYPE refresh_token_event_type AS ENUM ('ISSUED', 'USED', 'REVOKED', 'COMPROMISED', 'REPLACED');

-- =============================================================================
-- CLIENTS TABLE
-- =============================================================================
-- Represents client applications that can authenticate users.
-- This is the root entity for the authentication system.
-- =============================================================================
CREATE TABLE IF NOT EXISTS clients (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    ip_address INET NOT NULL,
    status client_status NOT NULL DEFAULT 'PENDING',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT uq_clients_ip_address UNIQUE (ip_address)
);

COMMENT ON TABLE clients IS 'Represents client applications in the authentication system';
COMMENT ON COLUMN clients.id IS 'Unique identifier for the client (auto-generated UUID)';
COMMENT ON COLUMN clients.status IS 'Current enrollment status of the client';
COMMENT ON COLUMN clients.created_at IS 'Timestamp when the client was created';

-- =============================================================================
-- ENROLLMENT_NONCES TABLE
-- =============================================================================
-- Stores one-time nonces used during the client enrollment process.
-- Nonces are security tokens that can only be used once and expire after a set time.
-- =============================================================================
CREATE TABLE IF NOT EXISTS enrollment_nonces (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    client_id UUID NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    nonce UUID DEFAULT gen_random_uuid() NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT uq_enrollment_nonces_nonce UNIQUE (nonce),
    CONSTRAINT enrollment_nonces_expires_after_created CHECK (expires_at > created_at)
);

CREATE INDEX IF NOT EXISTS idx_enrollment_nonces_client_id ON enrollment_nonces(client_id);

COMMENT ON TABLE enrollment_nonces IS 'Stores one-time nonces for secure client enrollment';
COMMENT ON COLUMN enrollment_nonces.id IS 'Unique identifier for the nonce record';
COMMENT ON COLUMN enrollment_nonces.client_id IS 'Reference to the client being enrolled';
COMMENT ON COLUMN enrollment_nonces.nonce IS 'The nonce value (unique per enrollment)';
COMMENT ON COLUMN enrollment_nonces.expires_at IS 'When this nonce expires and becomes unusable';
COMMENT ON COLUMN enrollment_nonces.used_at IS 'When the nonce was used (NULL if not yet used)';
COMMENT ON COLUMN enrollment_nonces.created_at IS 'Timestamp when the nonce was created';

-- =============================================================================
-- ENROLLMENTS TABLE
-- =============================================================================
-- Stores the public key and enrollment details for clients.
-- One enrollment record per client (primary key is client_id).
-- The public key is used to verify client signatures.
-- =============================================================================
CREATE TABLE IF NOT EXISTS enrollments (
    client_id UUID PRIMARY KEY REFERENCES clients(id) ON DELETE CASCADE,
    public_key TEXT NOT NULL,
    public_key_fingerprint TEXT NOT NULL UNIQUE,
    enrolled_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE enrollments IS 'Stores enrollment details and public keys for authenticated clients';
COMMENT ON COLUMN enrollments.client_id IS 'Reference to the enrolled client (one-to-one relationship)';
COMMENT ON COLUMN enrollments.public_key IS 'The client public key in PEM format';
COMMENT ON COLUMN enrollments.public_key_fingerprint IS 'SHA256 fingerprint of the public key (unique identifier)';
COMMENT ON COLUMN enrollments.enrolled_at IS 'Timestamp when enrollment was completed';

-- =============================================================================
-- CLIENT_REQUESTS TABLE
-- =============================================================================
-- Audit trail for all requests made by enrolled clients.
-- Tracks request IDs and timestamps for security and debugging purposes.
-- =============================================================================
CREATE TABLE IF NOT EXISTS client_requests (
    request_id TEXT PRIMARY KEY,
    client_id UUID NOT NULL REFERENCES enrollments(client_id) ON DELETE CASCADE,
    request_timestamp TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT uq_client_requests_client_id_request_timestamp
        UNIQUE (client_id, request_timestamp),

    CONSTRAINT chk_client_requests_request_id_not_empty
        CHECK (btrim(request_id) <> '')
);

CREATE INDEX IF NOT EXISTS idx_client_requests_client_id ON client_requests(client_id);
CREATE INDEX IF NOT EXISTS idx_client_requests_created_at ON client_requests(created_at);

COMMENT ON TABLE client_requests IS 'Audit trail of all requests from enrolled clients';
COMMENT ON COLUMN client_requests.request_id IS 'Unique identifier for the request';
COMMENT ON COLUMN client_requests.client_id IS 'Reference to the client that made the request';
COMMENT ON COLUMN client_requests.request_timestamp IS 'Timestamp of the request';
COMMENT ON COLUMN client_requests.created_at IS 'Timestamp when this record was created';

-- =============================================================================
-- TRANFER_IDENTITY_REQUESTS TABLE
-- =============================================================================
-- Stores transfer identity requests which are used to securely transfer.
-- Each request has a unique value that can be used to identify and validate the transfer process.
-- =============================================================================
CREATE TABLE IF NOT EXISTS transfer_identity_requests (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    client_id UUID NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
    value TEXT NOT NULL,

    CONSTRAINT uq_transfer_identity_requests_value UNIQUE (value)
);

COMMENT ON TABLE transfer_identity_requests IS 'Stores transfer identity requests for secure identity transfer processes';
COMMENT ON COLUMN transfer_identity_requests.id IS 'Unique identifier for the transfer identity request';
COMMENT ON COLUMN transfer_identity_requests.client_id IS 'Reference to the client initiating the transfer request';
COMMENT ON COLUMN transfer_identity_requests.value IS 'Unique value for identifying the transfer request (must be unique)';

-- =============================================================================
-- SESSIONS TABLE
-- =============================================================================
-- Represents user sessions associated with client applications.
-- Each session tracks a user's authentication state and activity.
-- Enforces constraints: one active session per user (globally) and one per client.
-- =============================================================================
CREATE TABLE IF NOT EXISTS sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  username TEXT NOT NULL,
  client_id UUID NOT NULL REFERENCES clients(id) ON DELETE CASCADE,
  status session_status NOT NULL DEFAULT 'ACTIVE',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  expires_at TIMESTAMPTZ NOT NULL,
  last_activity_at TIMESTAMPTZ NOT NULL,
  idle_timeout INTERVAL NOT NULL DEFAULT '180000 milliseconds',

  CONSTRAINT sessions_expires_after_created CHECK (expires_at > created_at)
);

-- CONSTRAINT: One active session per username (globally)
-- Ensures a user cannot have multiple active sessions across different clients
CREATE UNIQUE INDEX IF NOT EXISTS uq_sessions_one_active_per_user ON sessions(username) WHERE status = 'ACTIVE';

-- CONSTRAINT: One active session per client
-- Ensures a user cannot have multiple active sessions on the same client
CREATE UNIQUE INDEX IF NOT EXISTS uq_sessions_one_active_per_client ON sessions(client_id) WHERE status = 'ACTIVE';

-- Performance index for lookups by username
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(username);

-- Performance index to find active sessions for a specific client
CREATE INDEX IF NOT EXISTS idx_sessions_client ON sessions(client_id);

-- Performance index to find sessions by status and expiration (for cleanup jobs)
CREATE INDEX IF NOT EXISTS idx_sessions_status_expires ON sessions(status, expires_at);

COMMENT ON TABLE sessions IS 'User sessions - represents an authenticated user connection to a client';
COMMENT ON COLUMN sessions.id IS 'Unique identifier for the session';
COMMENT ON COLUMN sessions.username IS 'Username of the authenticated user';
COMMENT ON COLUMN sessions.client_id IS 'Reference to the client application';
COMMENT ON COLUMN sessions.status IS 'Current status of the session';
COMMENT ON COLUMN sessions.created_at IS 'When the session was created';
COMMENT ON COLUMN sessions.expires_at IS 'When the session will expire';
COMMENT ON COLUMN sessions.last_activity_at IS 'Timestamp of the last activity (used for idle timeout)';
COMMENT ON COLUMN sessions.idle_timeout IS 'Duration of inactivity before session is considered idle';

-- =============================================================================
-- SESSION_EVENTS TABLE
-- =============================================================================
-- Audit trail for session lifecycle events.
-- Records all significant events that happen to a session for security and debugging.
-- =============================================================================
CREATE TABLE IF NOT EXISTS session_events (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  session_id UUID NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  event_type session_event_type NOT NULL,
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  user_agent TEXT NULL,
  reason TEXT NOT NULL DEFAULT '',
  meta JSONB NOT NULL DEFAULT '{}'::jsonb
);

-- Performance index for session history queries
CREATE INDEX IF NOT EXISTS idx_session_events_session_time ON session_events(session_id, occurred_at DESC);

-- Performance index to find events by type and time (for security analysis)
CREATE INDEX IF NOT EXISTS idx_session_events_type_time ON session_events(event_type, occurred_at DESC);

COMMENT ON TABLE session_events IS 'Audit trail of session lifecycle events';
COMMENT ON COLUMN session_events.id IS 'Unique identifier for this event record';
COMMENT ON COLUMN session_events.session_id IS 'Reference to the session this event pertains to';
COMMENT ON COLUMN session_events.event_type IS 'Type of event (CREATED, SEEN, CLOSED, COMPROMISED)';
COMMENT ON COLUMN session_events.occurred_at IS 'When this event occurred';
COMMENT ON COLUMN session_events.user_agent IS 'User agent string from the request (may be NULL)';
COMMENT ON COLUMN session_events.reason IS 'Human-readable reason for the event';
COMMENT ON COLUMN session_events.meta IS 'Additional metadata as JSON (extensible)';

-- =============================================================================
-- REFRESH_TOKENS TABLE
-- =============================================================================
-- Stores refresh tokens used to obtain new access tokens.
-- Each token is cryptographically hashed for security.
-- Supports token rotation - old tokens are marked as REPLACED with reference to new token.
-- =============================================================================
CREATE TABLE IF NOT EXISTS refresh_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id UUID NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL,
    status refresh_token_status NOT NULL DEFAULT 'ACTIVE',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    replaced_by_token_id UUID NULL REFERENCES refresh_tokens(id) ON DELETE SET NULL,

    CONSTRAINT refresh_tokens_expires_after_created CHECK (expires_at > created_at)
);

-- Unique constraint on token hash (prevents duplicate token hashes)
CREATE UNIQUE INDEX IF NOT EXISTS uq_refresh_tokens_hash ON refresh_tokens(token_hash);

-- Performance index to find tokens for a session
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_session ON refresh_tokens(session_id);

-- CONSTRAINT: One active refresh token per session
-- Ensures only one active token per session (supports token rotation)
CREATE UNIQUE INDEX IF NOT EXISTS uq_refresh_tokens_one_active_per_session ON refresh_tokens(session_id) WHERE status = 'ACTIVE';

COMMENT ON TABLE refresh_tokens IS 'Refresh tokens for obtaining new access tokens';
COMMENT ON COLUMN refresh_tokens.id IS 'Unique identifier for this token record';
COMMENT ON COLUMN refresh_tokens.session_id IS 'Reference to the session this token belongs to';
COMMENT ON COLUMN refresh_tokens.token_hash IS 'Cryptographic hash of the actual token (never store plaintext)';
COMMENT ON COLUMN refresh_tokens.status IS 'Current status of the token';
COMMENT ON COLUMN refresh_tokens.created_at IS 'When the token was issued';
COMMENT ON COLUMN refresh_tokens.expires_at IS 'When the token will expire';
COMMENT ON COLUMN refresh_tokens.replaced_by_token_id IS 'Reference to the new token if this was rotated';

-- =============================================================================
-- REFRESH_TOKEN_EVENTS TABLE
-- =============================================================================
-- Audit trail for refresh token lifecycle events.
-- Records all significant events for security and debugging.
-- =============================================================================
CREATE TABLE IF NOT EXISTS refresh_token_events (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    refresh_token_id UUID NOT NULL REFERENCES refresh_tokens(id) ON DELETE CASCADE,
    event_type refresh_token_event_type NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    user_agent TEXT NULL,
    reason TEXT NOT NULL DEFAULT '',
    meta JSONB NOT NULL DEFAULT '{}'::jsonb
);

-- Performance index for token event history queries
CREATE INDEX IF NOT EXISTS idx_refresh_token_events_token_time ON refresh_token_events(refresh_token_id, occurred_at DESC);

COMMENT ON TABLE refresh_token_events IS 'Audit trail of refresh token lifecycle events';
COMMENT ON COLUMN refresh_token_events.id IS 'Unique identifier for this event record';
COMMENT ON COLUMN refresh_token_events.refresh_token_id IS 'Reference to the refresh token this event pertains to';
COMMENT ON COLUMN refresh_token_events.event_type IS 'Type of event (ISSUED, USED, REVOKED, COMPROMISED, REPLACED)';
COMMENT ON COLUMN refresh_token_events.occurred_at IS 'When this event occurred';
COMMENT ON COLUMN refresh_token_events.user_agent IS 'User agent string from the request (may be NULL)';
COMMENT ON COLUMN refresh_token_events.reason IS 'Human-readable reason for the event';
COMMENT ON COLUMN refresh_token_events.meta IS 'Additional metadata as JSON (extensible)';
