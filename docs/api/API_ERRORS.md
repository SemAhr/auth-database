# Error Responses

## Possible Status Codes

* `400 Bad Request`: Invalid request format or missing required fields.
* `401 Unauthorized`: Invalid or expired `accessToken` or `refreshToken`.
* `403 Forbidden`: Valid token but insufficient permissions.
* `404 Not Found`: Resource not found.
* `500 Internal Server Error`: Unexpected server error.
* `502 Bad Gateway`: Server acting as a gateway received an invalid response.
* `503 Service Unavailable`: Temporary server unavailability.

## Error Body

```json
{
  "error": "Error name",
  "statusCode": 500,
  "message": "Error message or description"
}
```
