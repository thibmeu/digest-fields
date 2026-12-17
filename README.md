# digest-fields

Generate and verify HTTP digest fields with Web Crypto. Supports [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html), [HTTP Unencoded Digest, draft 05](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-unencoded-digest-05), and [HTTP Problem Types for Digest Fields, draft 06](https://datatracker.ietf.org/doc/html/draft-ietf-httpapi-digest-fields-problem-types-06). ESM with TypeScript declarations.

```sh
npm install digest-fields
```

Use an ES2022 runtime with Web Crypto (Node.js, Cloudflare Workers or a browser in a secure context).

```ts
import { CONTENT_DIGEST_HEADER, digest, verifyDigest } from "digest-fields";

const body = new TextEncoder().encode('{"hello": "world"}\n');
const headers = new Headers({ [CONTENT_DIGEST_HEADER]: await digest(body) });

await verifyDigest(body, headers.get(CONTENT_DIGEST_HEADER)); // throws DigestError on failure
```

## Choosing the bytes

The same functions handle header and trailer values. Supply an ArrayBuffer or a view over the exact bytes for each field.

| Field | Bytes to hash | Example for a gzip range response |
| --- | --- | --- |
| Content-Digest | Actual message content after removing transfer framing | The transmitted range of gzip bytes |
| Repr-Digest | Entire selected representation with content codings applied | The complete gzip file |
| Unencoded-Digest | Entire selected representation after removing all content codings | The complete decompressed file |

For HEAD, content is empty. Representation digests still cover the complete selected representation. Fetch often decodes content automatically. For a full, decoded response, use Unencoded-Digest. Recompressing may produce different bytes. For a partial response, reconstruct the complete representation before checking either representation digest.

## Preferences

Each digest field has a corresponding preference field. Both names are exported as constants.

| Digest field | Preference field |
| --- | --- |
| `CONTENT_DIGEST_HEADER` | `WANT_CONTENT_DIGEST_HEADER` |
| `REPR_DIGEST_HEADER` | `WANT_REPR_DIGEST_HEADER` |
| `UNENCODED_DIGEST_HEADER` | `WANT_UNENCODED_DIGEST_HEADER` |

```ts
import { digest, parseWantDigest, selectAlgorithm, serializeWantDigest } from "digest-fields";

const want = serializeWantDigest({ "sha-512": 3, "sha-256": 10, unixsum: 0 });
const algorithm = selectAlgorithm(parseWantDigest(want));
const body = new TextEncoder().encode("An unexceptional string\n");
if (algorithm) {
  const headers = new Headers({ "Unencoded-Digest": await digest(body, algorithm) });
  console.log(headers.get("Unencoded-Digest"));
}
```

Weights are integers from 0 to 10. Selection takes the highest positive supported weight, prefers SHA-512 on ties and returns `undefined` if none qualify. Preferences are hints. Apply your own requirements when verifying.

## Verification policy

- `digest(bytes)` defaults to SHA-256. Pass `"sha-512"` for SHA-512 or `["sha-256", "sha-512"]` for both. Web Crypto hashes the entire input in memory; for large payloads, hash incrementally and format the output with `serializeDigest()`.
- `verifyDigest(bytes, field, required?)` resolves if every supported digest present matches, and throws a `DigestError` otherwise. Its `code` is `"missing"`, `"malformed"`, `"unsupported"` (no SHA-256 or SHA-512 digest), `"invalid"` (wrong byte length) or `"mismatch"`. Passing `required` (e.g. `"sha-512"`) checks for its presence before `"unsupported"`, so its absence always throws `"missing"`. Web Crypto errors propagate.
- `parseDigest(field)` returns a record of Uint8Array values. `serializeDigest(record)` accepts precomputed bytes, including output from an incremental hasher. Both field parsers preserve unknown algorithm names, ignore parameters and throw on invalid syntax or member types. Structured Fields uses the last occurrence of a repeated key.

## Problem details

Convert a `DigestError` to an [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457.html) Problem Details object with `digestProblem(error, header?)`, or build multi-header and preference responses directly with `unsupportedAlgorithmsProblem`, `invalidDigestsProblem` and `mismatchedDigestsProblem`.

```ts
import {
  CONTENT_DIGEST_HEADER,
  DigestError,
  PROBLEM_JSON_MEDIA_TYPE,
  digestProblem,
  verifyDigest,
} from "digest-fields";

try {
  await verifyDigest(body, headers.get(CONTENT_DIGEST_HEADER));
} catch (err) {
  if (err instanceof DigestError) {
    const problem = digestProblem(err, CONTENT_DIGEST_HEADER);
    if (problem) {
      return new Response(JSON.stringify(problem), {
        status: problem.status,
        headers: { "Content-Type": PROBLEM_JSON_MEDIA_TYPE },
      });
    }
    return new Response("Bad Request", { status: 400 });
  }
  throw err;
}
```

`digestProblem` returns `undefined` for `"missing"` and `"malformed"` (the draft defines no problem types for absent or syntactically invalid fields). Use the standalone builders for multi-header errors or unsupported `Want-*-Digest` preferences:

```ts
import { WANT_REPR_DIGEST_HEADER, unsupportedAlgorithmsProblem } from "digest-fields";

const problem = unsupportedAlgorithmsProblem([
  { algorithm: "md5", header: WANT_REPR_DIGEST_HEADER },
]);
```

## Security notes

- A digest alone cannot authenticate a sender. An attacker who can replace both the bytes and the field can recompute the digest. Protect the field and relevant metadata with an authenticated channel or an HTTP message signature.
- Problem Details responses disclose verification details (which algorithms mismatched, server algorithm support, or length policy; see [draft-06 §4](https://datatracker.ietf.org/doc/html/draft-ietf-httpapi-digest-fields-problem-types-06#section-4)). Omit `header` in `digestProblem(err)` to drop the extension array, or return a generic `400` on sensitive endpoints.
- Bound incoming header sizes at the HTTP layer, and synchronize any writers to a `SharedArrayBuffer`-backed view before hashing or verifying it.

## Development

Run `npm ci`, then `npm test`. The same tests run in Workers with `npm run test:workers` and in Chromium and Firefox with `npm run test:browser` after `npx playwright install chromium firefox`.

Run `npm run lint`, `npm run typecheck`, `npm run build` and `npm run check:package` before publishing.

## License

MIT
