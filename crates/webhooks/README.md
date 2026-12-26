# ferrlabs-webhooks

Inbound webhook verification: HMAC-SHA256 signatures and idempotent delivery dedup.

## Signatures

`verify_hex`, `verify_github` and `verify_timestamped` compare signatures in constant time. An empty secret is always rejected with `SignatureError::EmptySecret` (wrapped in `TimestampedError::Signature` for `verify_timestamped`), before any header parsing, because `HMAC("", body)` can be computed by anyone. Load the secret from configuration and fail at startup when it is unset.

## Delivery dedup

`InMemoryDeliveryStore` is bounded: entries expire after a TTL (24 hours by default) and at most `max_entries` (100000 by default) are kept, evicting the oldest first. Use `InMemoryDeliveryStore::with_limits(ttl, max_entries)` to change both. Expired entries are purged on `record()`.

Use the return value of `record()`: it returns `true` for the first delivery and `false` for a duplicate, atomically. Calling `seen()` and then `record()` is a check-then-act race between concurrent deliveries.
