# digest-fields

Generate and verify HTTP digest fields with Web Crypto. Supports [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html) and [HTTP Unencoded Digest, draft 05](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-unencoded-digest-05). ESM with TypeScript declarations.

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

- `digest(bytes)` defaults to SHA-256. Pass `"sha-512"` for SHA-512 or `["sha-256", "sha-512"]` for both. Web Crypto takes the whole input at once.
- `verifyDigest(bytes, field, required?)` resolves if every supported digest present matches, and throws a `DigestError` otherwise. Its `code` is `"missing"`, `"malformed"`, `"unsupported"` (no SHA-256 or SHA-512 digest) or `"mismatch"`. Pass `"sha-512"` as the third argument to require its presence; its absence is `"missing"`. Web Crypto errors propagate.
- `parseDigest(field)` returns a record of Uint8Array values. `serializeDigest(record)` accepts precomputed bytes, including output from an incremental hasher. Both field parsers preserve unknown algorithm names, ignore parameters and throw on invalid syntax or member types. Structured Fields uses the last occurrence of a repeated key.

A digest alone cannot authenticate a sender. An attacker who can replace both the bytes and the field can recompute the digest. Protect the field and relevant metadata with an authenticated channel or an HTTP message signature.

## Development

Run `npm ci`, then `npm test`. The same tests run in Workers with `npm run test:workers` and in Chromium and Firefox with `npm run test:browser` after `npx playwright install chromium firefox`.

Run `npm run lint`, `npm run typecheck`, `npm run build` and `npm run check:package` before publishing.

## License

MIT
