# Cloudflare Worker

1. `npm install`
2. `npx wrangler login`
3. `npx wrangler kv namespace create PUSH_SUBSCRIPTIONS`
4. Wstaw zwrócone KV namespace ID do `wrangler.toml`.
5. Ustaw `ALLOWED_ORIGIN` i `VAPID_PUBLIC_KEY` w `wrangler.toml`.
6. Ustaw sekret: `npx wrangler secret put PUSH_ADMIN_TOKEN`
7. `npx wrangler deploy`

Endpointy:
- `GET /health`
- `GET /config`
- `POST /subscribe` — body `{ "subscription": PushSubscription }`
- `POST /unsubscribe` — body `{ "endpoint": "..." }`
- `GET /admin/subscriptions` — wymaga `Authorization: Bearer <PUSH_ADMIN_TOKEN>`

Worker przechowuje subskrypcje, a GitHub Actions pobiera je i wysyła Web Push
pakietem Node `web-push`. Prywatny klucz VAPID pozostaje sekretem GitHub Actions.
