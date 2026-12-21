const json = (data, status = 200, origin = "*") =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "access-control-allow-origin": origin,
      "access-control-allow-methods": "GET,POST,DELETE,OPTIONS",
      "access-control-allow-headers": "content-type,authorization",
      "cache-control": "no-store"
    }
  });

function allowedOrigin(request, env) {
  const origin = request.headers.get("Origin") || "";
  // GitHub Actions calls the admin API server-to-server and has no Origin header.
  if (!origin) return "*";
  if (!env.ALLOWED_ORIGIN || origin === env.ALLOWED_ORIGIN) return origin;
  return null;
}

function authorized(request, env) {
  const token = (request.headers.get("Authorization") || "").replace(/^Bearer\s+/i, "");
  return !!env.PUSH_ADMIN_TOKEN && token === env.PUSH_ADMIN_TOKEN;
}

export default {
  async fetch(request, env) {
    const origin = allowedOrigin(request, env);
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: {
          "access-control-allow-origin": origin || "null",
          "access-control-allow-methods": "GET,POST,DELETE,OPTIONS",
          "access-control-allow-headers": "content-type,authorization",
          "access-control-max-age": "86400"
        }
      });
    }
    if (!origin) return json({ error: "Origin not allowed" }, 403, "null");

    const url = new URL(request.url);

    if (url.pathname === "/health" && request.method === "GET") {
      return json({ status: "ok", service: "CVE Radar Push Worker" }, 200, origin);
    }

    if (url.pathname === "/config" && request.method === "GET") {
      return json({ vapidPublicKey: env.VAPID_PUBLIC_KEY || "" }, 200, origin);
    }

    if (url.pathname === "/subscribe" && request.method === "POST") {
      let body;
      try { body = await request.json(); } catch { return json({ error: "Invalid JSON" }, 400, origin); }
      const sub = body.subscription;
      if (!sub || !sub.endpoint || !sub.keys || !sub.keys.p256dh || !sub.keys.auth) {
        return json({ error: "Invalid PushSubscription" }, 400, origin);
      }
      const key = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(sub.endpoint));
      const id = [...new Uint8Array(key)].map(b => b.toString(16).padStart(2, "0")).join("");
      await env.PUSH_SUBSCRIPTIONS.put(id, JSON.stringify(sub));
      return json({ subscribed: true }, 201, origin);
    }

    if (url.pathname === "/unsubscribe" && request.method === "POST") {
      let body;
      try { body = await request.json(); } catch { return json({ error: "Invalid JSON" }, 400, origin); }
      const endpoint = body.endpoint;
      if (!endpoint) return json({ error: "endpoint required" }, 400, origin);
      const key = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(endpoint));
      const id = [...new Uint8Array(key)].map(b => b.toString(16).padStart(2, "0")).join("");
      await env.PUSH_SUBSCRIPTIONS.delete(id);
      return json({ unsubscribed: true }, 200, origin);
    }

    if (url.pathname === "/admin/subscriptions" && request.method === "GET") {
      if (!authorized(request, env)) return json({ error: "Unauthorized" }, 401, origin);
      const list = await env.PUSH_SUBSCRIPTIONS.list();
      const subscriptions = [];
      for (const key of list.keys) {
        const value = await env.PUSH_SUBSCRIPTIONS.get(key.name);
        if (value) {
          try { subscriptions.push(JSON.parse(value)); } catch {}
        }
      }
      return json({ count: subscriptions.length, subscriptions }, 200, origin);
    }

    return json({ error: "Not found" }, 404, origin);
  }
};
