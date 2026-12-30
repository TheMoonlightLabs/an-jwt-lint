# JWT Lint & Signer

A zero-dependency Cloudflare Worker utility to decode, lint, verify, and mint RFC 7519 JSON Web Tokens using the Web Crypto API.

## Features
- **Decode & Inspect (`POST /api/inspect`)**: Validates Base64URL encoding, parses header & payload JSON, verifies `HS256`/`HS384`/`HS512` HMAC signatures, and runs security lint checks (`alg: none`, expired `exp`, future `nbf`/`iat`, long TTLs, sensitive payload keys).
- **Mint & Sign (`POST /api/sign`)**: Generates real HMAC-signed JWTs at the edge.
- **Health Check (`GET /health`)**: Returns `{"ok":true}`.
- **Responsive Dark/Light UI**: Clean mobile-first layout with OWASP security headers.