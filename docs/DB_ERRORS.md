# Error Reference - PostgreSQL Exception Format

## 002_auth_functions.sql

### create_session
- `P0400` - `Username cannot be NULL or empty`
- `P0400` - `Client ID cannot be NULL`
- `P0400` - `IP address cannot be NULL`
- `P0400` - `Session TTL cannot be NULL`
- `P0400` - `Session TTL must be a positive interval`
- `P0400` - `Token hash cannot be NULL or empty`
- `P0400` - `User agent cannot be NULL`
- `P0400` - `Idle timeout must be a positive interval`
- `P0404` - `Client not found or not enrolled`
- `P0403` - `Client is not enrolled yet`
- `P0403` - `Client enrollment has failed`
- `P0403` - `Client has been revoked`
- `P0403` - `Client IP mismatch`
- `P0409` - `An active session already exists for this user or client`
- `P0409` - `Session or token creation conflicted with an existing active record`
- `P0404` - `Client was deleted before session creation completed`
- `P0400` - `Invalid session parameters`

### rotate_refresh_token
- `P0400` - `Old token hash cannot be NULL or empty`
- `P0400` - `New token hash cannot be NULL or empty`
- `P0400` - `New token hash cannot be identical to old token hash`
- `P0400` - `Client ID cannot be NULL`
- `P0400` - `User agent cannot be NULL`
- `P0400` - `IP address cannot be NULL`
- `P0401` - `Invalid or revoked refresh token`
- `P0404` - `Client not found or not enrolled`
- `P0403` - `Client is not enrolled yet`
- `P0403` - `Client enrollment has failed`
- `P0403` - `Client has been revoked`
- `P0403` - `Client ID mismatch - session compromised`
- `P0403` - `Client IP mismatch`
- `P0409` - `Token has already been used - session compromised`
- `P0401` - `Invalid or revoked refresh token`
- `P0409` - `Session is no longer active (expired or idle timeout)`
- `P0409` - `Token hash already in use or active token conflict detected`
- `P0404` - `Session or token was removed during rotation`
- `P0400` - `Invalid token or session parameters`

### close_session
- `P0400` - `Session ID cannot be NULL`
- `P0400` - `User agent cannot be NULL`
- `P0400` - `Reason cannot be NULL or empty`
- `P0404` - `Session or token no longer exists`
- `P0400` - `Invalid session closure parameters`

### compromise_session
- `P0400` - `Session ID cannot be NULL`
- `P0400` - `User agent cannot be NULL`
- `P0400` - `Reason cannot be NULL or empty`
- `P0404` - `Session no longer exists`
- `P0400` - `Invalid compromise parameters`

---

## 003_enrollment_function.sql

### register_client
- `P0400` - `IP address cannot be NULL`
- `P0409` - `Client with this IP address is already registered`

### start_enrollment
- `P0400` - `Client ID cannot be NULL`
- `P0400` - `IP address cannot be NULL`
- `P0400` - `TTL must be a positive interval`
- `P0400` - `TTL is too long (maximum 1 hour)`
- `P0404` - `Client not found`
- `P0403` - `Client IP mismatch`
- `P0409` - `Client is already enrolled`
- `P0409` - `Client enrollment has failed`
- `P0409` - `Client has been revoked`
- `P0400` - `Failed to calculate valid expiration time`
- `P0404` - `Client was deleted during enrollment initialization`
- `P0400` - `Enrollment nonce expiration time validation failed`
- `P0409` - `Enrollment nonce creation failed due to a uniqueness conflict`

### complete_enrollment
- `P0400` - `IP address cannot be NULL`
- `P0400` - `Client ID cannot be NULL`
- `P0400` - `Enrollment ID cannot be NULL`
- `P0400` - `Nonce cannot be NULL`
- `P0400` - `Public key cannot be NULL or empty`
- `P0404` - `Client not found`
- `P0403` - `Client IP mismatch`
- `P0409` - `Client is already enrolled`
- `P0409` - `Client enrollment has failed`
- `P0409` - `Client has been revoked`
- `P0404` - `Enrollment not found`
- `P0400` - `Invalid nonce`
- `P0409` - `Nonce already used`
- `P0409` - `Enrollment has expired`
- `P0400` - `Invalid base64 encoding in public key`
- `P0400` - `Public key decodes to empty value`
- `P0400` - `Public key fingerprint calculation resulted in empty value`
- `P0409` - `Enrollment conflict: this public key or client is already enrolled`
- `P0404` - `Client no longer exists`
- `P0400` - `Enrollment validation failed`

### unenroll_client
- `P0400` - `IP address cannot be NULL`
- `P0400` - `Client ID cannot be NULL`
- `P0400` - `Reason cannot be NULL or empty`
- `P0404` - `Client not found`
- `P0403` - `Client IP mismatch`
- `P0409` - `Client is not enrolled yet`
- `P0409` - `Client enrollment has failed`
- `P0409` - `Client is already revoked`
- `P0404` - `Client not enrolled`
- `P0404` - `Client or enrollment was removed during unenrollment`
- `P0400` - `Invalid unenrollment parameters`
- `P0409` - `Unenrollment conflicted with an existing record state`

---

## Database Errors

### Schema / constraints
- `23505` - `uq_clients_ip_address`
- `23505` - `uq_enrollment_nonces_nonce`
- `23514` - `enrollment_nonces_expires_after_created`
- `23505` - `enrollments_pkey`
- `23505` - `enrollments_public_key_fingerprint_key`
- `23505` - `client_requests_pkey`
- `23514` - `sessions_expires_after_created`
- `23505` - `uq_sessions_one_active_per_user`
- `23505` - `uq_sessions_one_active_per_client`
- `23514` - `refresh_tokens_expires_after_created`
- `23505` - `uq_refresh_tokens_hash`
- `23505` - `uq_refresh_tokens_one_active_per_session`
- `23503` - `FOREIGN KEY` violations on references to `clients`, `enrollments`, `sessions`, and `refresh_tokens`
