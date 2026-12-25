# Getting the raw body, by framework

The bytes to hash are the ones that arrived, before anything parses, trims, decodes or prints them. Read them once, verify,
then parse those same bytes.

## Contents
Express, Fastify, NestJS, Next.js, Hono and Workers, FastAPI, Flask, Django, Rails, Go, PHP and Laravel, Spring, ASP.NET Core,
AWS Lambda, proxies and tunnels

## Express

Middleware runs in the order it is registered. Put the webhook route above the JSON parser:

```js
app.post('/webhooks/stripe', express.raw({ type: '*/*' }), handler);   // req.body is a Buffer
app.use(express.json());                                               // everything else
```

If the parser must stay global, keep a copy: `express.json({ verify: (req, _res, buf) => { req.rawBody = buf; } })`. That copy
exists only for content types this parser accepts. Form posts (Slack, Twilio) need the same option on `express.urlencoded`.

Symptom of the wrong order: `req.body` is an object, or `[object Object]` was hashed. On Firebase and Google Cloud Functions the
body is already parsed, and `req.rawBody` is provided.

## Fastify

The default JSON parser discards the bytes. Inside a plugin that only holds the webhook route:

```js
app.register(async (hooks) => {
  hooks.addContentTypeParser('application/json', { parseAs: 'buffer' }, (_req, body, done) => done(null, body));
  hooks.post('/webhooks/stripe', handler);                              // request.body is a Buffer
});
```

Registering it in a plugin keeps other routes unaffected.

## NestJS

`NestFactory.create(AppModule, { rawBody: true })`, then take `req: RawBodyRequest<Request>` and use `req.rawBody`.

## Next.js

App Router: `const body = await request.text()` before any `request.json()`. The stream can be read once.

Pages Router: export `config = { api: { bodyParser: false } }` from the route file and collect the stream into a Buffer. The
setting works per file, and has no effect in the App Router.

Middleware that reads or rewrites the request can also consume the body. Exclude the webhook path from its matcher.

## Hono and Cloudflare Workers

`const body = await c.req.text()` or `await request.text()`. For bytes that may not be UTF-8, use `arrayBuffer()`. Do not call
`json()` first and stringify the result.

## FastAPI and Starlette

```python
@app.post("/webhooks/stripe")
async def hook(request: Request):
    body = await request.body()        # bytes
```

Declaring a Pydantic model or `Body()` parameter makes FastAPI parse the request. `await request.body()` still works in that
case, but `json.dumps(model)` never gives the original bytes back. With `Form()` parameters the stream is consumed, so avoid them here.

## Flask

`body = request.get_data()` before touching `request.form`. Reading `request.form` first consumes the stream, and `get_data()`
then returns nothing.

## Django

`request.body`, before `request.POST` or `request.read()`. Reading in the other order can raise `RawPostDataException`. Mark the view `@csrf_exempt`, and
only that view. In Django REST Framework, read `request.body` before `request.data`.

## Rails

`request.raw_post`. `params.to_json` is a different document: it is parsed, and also holds the route's own keys. In the
webhook controller use `skip_before_action :verify_authenticity_token`, limited to that action.

## Go

```go
body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
```

If later code reads `r.Body` again, put the bytes back: `r.Body = io.NopCloser(bytes.NewReader(body))`. Encoding a struct with
`json.Marshal` drops unknown fields, reorders keys and escapes `<`, `>` and `&`.

## PHP and Laravel

`file_get_contents('php://input')`, or `$request->getContent()` in Laravel. It is empty for `multipart/form-data`. Laravel's
default middleware trims strings and turns empty ones into null, which changes Twilio's form fields: compute from the raw
body. Exempt the route from CSRF checks (a 419 is that check, not the signature).

## Spring

Take `@RequestBody byte[] body` (or `String` if the charset is certainly UTF-8), not a mapped object.

## ASP.NET Core

Read `Request.Body` into a byte array before model binding. If something else needs it too, call `Request.EnableBuffering()`
first and set `Request.Body.Position = 0` afterwards.

## AWS Lambda

`event.body` is the raw text, unless `event.isBase64Encoded` is true, in which case base64-decode it first. Header names are
lower case with HTTP APIs and function URLs, and as sent with REST APIs. A REST API with a non-proxy integration needs a
mapping template to pass the raw body at all.

## Proxies and tunnels

They normally leave the body alone but change the URL the app sees. That only matters to providers that sign the URL (Twilio,
Square, HubSpot). Prefer the public URL from configuration. If you build it from `X-Forwarded-Proto` and `X-Forwarded-Host`, accept
those headers only from your own proxy, because a client can send them too.
