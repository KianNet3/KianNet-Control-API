const DEFAULT_POLICY = {
  enabled: true,
  maintenance: false,
  blocked: false,
  minVersionCode: 0,
  latestVersionName: "2.4.3",
  updateUrl: "",
  message: "KianNet is running"
};

const headers = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store",
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers });
}

function cleanPolicy(input) {
  const p = input || {};
  const updateUrl = typeof p.updateUrl === "string" ? p.updateUrl : "";

  if (updateUrl && !updateUrl.startsWith("https://")) {
    throw new Error("updateUrl must use HTTPS");
  }

  return {
    enabled: p.enabled !== false,
    maintenance: p.maintenance === true,
    blocked: p.blocked === true,
    minVersionCode: Math.max(0, Math.floor(Number(p.minVersionCode) || 0)),
    latestVersionName: String(p.latestVersionName || "").slice(0, 40),
    updateUrl: updateUrl.slice(0, 500),
    message: String(p.message || "").slice(0, 500)
  };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers });
    }

    if (url.pathname === "/policy" && request.method === "GET") {
      try {
        const row = await env.DB.prepare(
          "SELECT policy_json FROM app_policy WHERE id = 1"
        ).first();

        const policy = row
          ? cleanPolicy(JSON.parse(row.policy_json))
          : DEFAULT_POLICY;

        return json({
          ...policy,
          expiresAt: Math.floor(Date.now() / 1000) + 300
        });
      } catch {
        return json({ error: "policy_unavailable" }, 503);
      }
    }

    if (url.pathname === "/admin/policy" && request.method === "POST") {
      const auth = request.headers.get("Authorization") || "";

      if (!env.ADMIN_TOKEN || auth !== `Bearer ${env.ADMIN_TOKEN}`) {
        return json({ error: "unauthorized" }, 401);
      }

      try {
        const policy = cleanPolicy(await request.json());

        await env.DB.prepare(
          "INSERT INTO app_policy (id, policy_json, updated_at) VALUES (1, ?, unixepoch()) ON CONFLICT(id) DO UPDATE SET policy_json = excluded.policy_json, updated_at = excluded.updated_at"
        ).bind(JSON.stringify(policy)).run();

        return json({ success: true, policy });
      } catch {
        return json({ error: "invalid_policy" }, 400);
      }
    }

    return json({ error: "not_found" }, 404);
  }
};
