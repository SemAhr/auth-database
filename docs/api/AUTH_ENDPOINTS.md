# Authentication Endpoints

## Sign In

### Request

```http
POST /auth/sign-in
X-Client-Id: 8c1b3a8f-8e55-4dbe-8a4f-bb6cc6bfb2e1
X-Request-Id: 6df5c693-ec67-4c17-a79c-93f95d91f2c1
X-Timestamp: 2026-03-31T18:05:00Z
X-Digital-Signature: <base64>
Content-Type: application/json
```

### Body

```json
{
  "username": "username",
  "password": "password"
}
```

### Response 201

```json
{
  "accessToken": "eyJhbGciOiJIUzI1NiIs...",
  "refreshToken": "d1f1e2c3b4a5..."
}
```

### Server Behavior

* Validates the provided credentials.
* If valid, generates an `accessToken` and `refreshToken`.
* Returns the tokens in the response.

## Refresh Token

### Request

```http
POST /auth/refresh
X-Client-Id: 8c1b3a8f-8e55-4dbe-8a4f-bb6cc6bfb2e1
X-Request-Id: 6df5c693-ec67-4c17-a79c-93f95d91f2c1
X-Timestamp: 2026-03-31T18:05:00Z
X-Digital-Signature: <base64>
Content-Type: application/json
```

### Body

```json
{
  "refreshToken": "d1f1e2c3b4a5..."
}
```

### Response 201

```json
{
  "accessToken": "eyJhbGciOiJIUzI1NiIs...",
  "refreshToken": "e2c3b4a5d1f1..."
}
```

### Server Behavior

* Validates the provided `refreshToken`.
* If valid, generates a new `accessToken` and `refreshToken`.
* Returns the new tokens in the response.

## Sign Out

### Request

```http
POST /auth/sign-out
X-Client-Id: 8c1b3a8f-8e55-4dbe-8a4f-bb6cc6bfb2e1
X-Request-Id: 6df5c693-ec67-4c17-a79c-93f95d91f2c1
X-Timestamp: 2026-03-31T18:05:00Z
X-Digital-Signature: <base64>
Authorization: Bearer eyJhbGciOiJIUzI1NiIs...
Content-Type: application/json
```

### Body

No body.

### Response 201

```json
{
  "message": "Signed out successfully."
}
```

### Server Behavior

* Validates the provided `accessToken`.
* If valid, invalidates the token and any associated `refreshToken`.
* Returns a success message in the response.
