# jwt-helper
Helper class for JWT verification in Lohres projects.

## Installation

```bash
composer require lohres/jwt-helper
```

## Minimal usage

```php
<?php declare(strict_types=1);

use Lohres\JwtHelper\JwtHelper;

$helper = new JwtHelper([
    JwtHelper::APP_NAME => 'my-app',
    JwtHelper::KEYS_PATH => __DIR__ . '/keys',
]);

$claims = $helper->checkToken($jwt);
```

Expected key file:

- Path: `<keysPath>/<appName>.cache`
- Format: JWK JSON (symmetric key), for example:

```json
{
  "kty": "oct",
  "k": "base64url-encoded-secret"
}
```

## Validation behavior

- Header: only `HS256` is accepted.
- Claims: `iss`, `sub`, `aud`, `exp`, `iat`, `nbf` are required.
- Signature: verified with the configured JWK key.

## Typical errors

- `RuntimeException("Forbidden", 403)`:
  - invalid header algorithm
  - invalid signature
  - invalid audience or expired/not-yet-valid token
  - invalid key payload/parse failure
- `RuntimeException("jwt key file not found")`:
  - key file does not exist at `<keysPath>/<appName>.cache`
- `RuntimeException("jwt key file is not readable")`:
  - key file exists but cannot be read
- `RuntimeException("config for jwt invalid: ...")`:
  - missing or invalid `appName` / `keysPath`
