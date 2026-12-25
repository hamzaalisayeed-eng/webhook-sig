# Hardening a webhook endpoint

## What each check stops

| Check | Without it |
|---|---|
| Signature over raw bytes | Anyone who finds the URL can send events |
| Constant-time comparison | Response times can leak the expected value a byte at a time |
| Timestamp window | A recorded request can be sent again much later |
| Unique event id | A provider's retry, or a replay inside the window, is processed twice |
| Refusing to start without a secret | An empty key is a valid HMAC key that everyone knows |

The timestamp helps only if it is part of the signed content. GitHub, Shopify, Meta and others sign no time, so for them
duplicate detection is the whole defence against replays, and ids should be kept for a long time.

## Order of work

1. Limit the body size and read the raw bytes.
2. Reject a missing or malformed signature header with 400 or 401.
3. Compute the HMAC and compare in constant time. Accept if any signature in the header matches any active secret.
4. Check the timestamp against the provider's window, in both directions.
5. Parse the body.
6. Insert the event id into a table with a unique constraint. If it exists, answer 200 and stop.
7. Queue the work, and answer 2xx before the provider's timeout.

Do 6 and the queueing in one transaction. An id stored before a crash would make the retry look like a duplicate, and the
event would be lost.

## Status codes

Providers retry on anything but 2xx, and some disable an endpoint that keeps failing. So answer 2xx to duplicates and to event types you
ignore, 4xx to bad signatures, and 5xx only when a retry could help. A malformed signature should not cause a 500: in Node,
`timingSafeEqual` throws when lengths differ.

## Rotation

Accept the old and the new secret during the change, log which one matched (its name, not its value), and remove the old one
when it is no longer used. Some providers sign with both for a while and send two signatures. Others switch at once, or keep
signing retries of older events with the old secret (Razorpay).

## Logging

Log the provider, event id, header names, body length and outcome. Do not log the secret, or the computed signature
outside a short debugging session: it is a valid signature for whatever body was sent.

## Tests worth keeping in the project

Make fixtures with `whsig.py sign` and a made-up secret, and freeze the clock. Cover a valid request, one changed byte, a wrong secret, no
header, an old timestamp and a duplicate. Store body fixtures as binary (`*.body -text` in `.gitattributes`), or git may
change their line endings on another machine.
