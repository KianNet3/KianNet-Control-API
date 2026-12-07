const DEFAULT_POLICY = {
  enabled: true,
  maintenance: false,
  blocked: false,
  minVersionCode: 0,
  latestVersionName: "2.4.5",
  updateUrl: "",
  message: "KianNet is running",
  adEnabled: false,
  adTitle: "",
  adText: "",
  adImageUrl: "",
  adDurationSeconds: 6,
  adPriority: 1,
  adStartsAt: "",
  adEndsAt: ""
};

const headers = {
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store, no-cache, must-revalidate",
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization"
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers });
}

function cleanPolicy(input) {
  const p = input || {};
  const updateUrl = typeof p.updateUrl === "string" ? p.updateUrl.trim() : "";
  const adImageUrl = typeof p.adImageUrl === "string" ? p.adImageUrl.trim() : "";

  if (updateUrl && !updateUrl.startsWith("https://")) {
    throw new Error("updateUrl must use HTTPS");
  }
  if (adImageUrl && !adImageUrl.startsWith("https://")) {
    throw new Error("adImageUrl must use HTTPS");
  }

  const duration = Number(p.adDurationSeconds ?? 6);
  const priority = Number(p.adPriority ?? 1);
  if (!Number.isInteger(duration) || duration < 1 || duration > 120) {
    throw new Error("adDurationSeconds must be between 1 and 120");
  }
  if (!Number.isInteger(priority) || priority < 1 || priority > 3) {
    throw new Error("adPriority must be between 1 and 3");
  }

  const startsAt = typeof p.adStartsAt === "string" ? p.adStartsAt.slice(0, 40) : "";
  const endsAt = typeof p.adEndsAt === "string" ? p.adEndsAt.slice(0, 40) : "";
  if (startsAt && endsAt && Date.parse(startsAt) > Date.parse(endsAt)) {
    throw new Error("adStartsAt must be before adEndsAt");
  }

  return {
    enabled: p.enabled !== false,
    maintenance: p.maintenance === true,
    blocked: p.blocked === true,
    minVersionCode: Math.max(0, Math.floor(Number(p.minVersionCode) || 0)),
    latestVersionName: String(p.latestVersionName || "2.4.5").slice(0, 40),
    updateUrl: updateUrl.slice(0, 500),
    message: String(p.message || "").slice(0, 1000),
    adEnabled: p.adEnabled === true,
    adTitle: String(p.adTitle || "").slice(0, 120),
    adText: String(p.adText || "").slice(0, 3000),
    adImageUrl: adImageUrl.slice(0, 1000),
    adDurationSeconds: duration,
    adPriority: priority,
    adStartsAt: startsAt,
    adEndsAt: endsAt
  };
}

function isAdmin(request, env) {
  const auth = request.headers.get("Authorization") || "";
  return Boolean(env.ADMIN_TOKEN) && auth === `Bearer ${env.ADMIN_TOKEN}`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers });
    }

    if (url.pathname === "/health" && request.method === "GET") {
      return json({ ok: true, service: "KianNet Control API" });
    }

    if (url.pathname === "/policy" && request.method === "GET") {
      try {
        const row = await env.DB.prepare(
          "SELECT policy_json FROM app_policy WHERE id = 1"
        ).first();
        const policy = row
          ? cleanPolicy({ ...DEFAULT_POLICY, ...JSON.parse(row.policy_json) })
          : DEFAULT_POLICY;
        const now = Date.now();
        const starts = policy.adStartsAt ? Date.parse(policy.adStartsAt) : 0;
        const ends = policy.adEndsAt ? Date.parse(policy.adEndsAt) : 0;
        const adInWindow = (!starts || now >= starts) && (!ends || now <= ends);
        return json({
          ...policy,
          adEnabled: policy.adEnabled && adInWindow,
          expiresAt: Math.floor(now / 1000) + 300
        });
      } catch {
        return json({ error: "policy_unavailable" }, 503);
      }
    }


    if (url.pathname === "/admin/upload-ad" && request.method === "POST") {
      if (!isAdmin(request, env)) return json({ error: "unauthorized" }, 401);
      if (!env.ASSETS) return json({ error: "storage_not_configured", detail: "Create the kiannet-assets R2 bucket and bind it as ASSETS." }, 503);
      try {
        const form = await request.formData();
        const file = form.get("image");
        if (!file || typeof file.arrayBuffer !== "function") {
          return json({ error: "image_required" }, 400);
        }
        if (file.size < 1 || file.size > 5 * 1024 * 1024) {
          return json({ error: "image_size_invalid" }, 400);
        }
        const allowed = {
          "image/jpeg": "jpg",
          "image/png": "png",
          "image/webp": "webp"
        };
        const extension = allowed[file.type];
        if (!extension) return json({ error: "image_type_invalid" }, 415);
        const key = `ads/${crypto.randomUUID()}.${extension}`;
        await env.ASSETS.put(key, await file.arrayBuffer(), {
          httpMetadata: {
            contentType: file.type,
            cacheControl: "public, max-age=86400"
          }
        });
        return json({ success: true, key, imageUrl: `${url.origin}/ad-image/${key}` });
      } catch {
        return json({ error: "image_upload_failed" }, 500);
      }
    }

    if (url.pathname.startsWith("/ad-image/") && request.method === "GET") {
      if (!env.ASSETS) return json({ error: "storage_not_configured" }, 503);
      const key = url.pathname.slice("/ad-image/".length);
      if (!key.startsWith("ads/") || key.includes("..")) return json({ error: "not_found" }, 404);
      const object = await env.ASSETS.get(key);
      if (!object) return json({ error: "not_found" }, 404);
      const responseHeaders = new Headers(headers);
      object.writeHttpMetadata(responseHeaders);
      responseHeaders.set("Cache-Control", "public, max-age=86400");
      responseHeaders.set("ETag", object.httpEtag);
      return new Response(object.body, { headers: responseHeaders });
    }

    if (url.pathname === "/admin/policy" && request.method === "GET") {
      if (!isAdmin(request, env)) return json({ error: "unauthorized" }, 401);
      try {
        const row = await env.DB.prepare(
          "SELECT policy_json FROM app_policy WHERE id = 1"
        ).first();
        const policy = row
          ? cleanPolicy({ ...DEFAULT_POLICY, ...JSON.parse(row.policy_json) })
          : DEFAULT_POLICY;
        return json(policy);
      } catch {
        return json({ error: "policy_unavailable" }, 503);
      }
    }

    if (url.pathname === "/admin/policy" && request.method === "POST") {
      if (!isAdmin(request, env)) return json({ error: "unauthorized" }, 401);
      try {
        const policy = cleanPolicy(await request.json());
        await env.DB.prepare(
          "INSERT INTO app_policy (id, policy_json, updated_at) VALUES (1, ?, unixepoch()) ON CONFLICT(id) DO UPDATE SET policy_json = excluded.policy_json, updated_at = excluded.updated_at"
        ).bind(JSON.stringify(policy)).run();
        return json({ success: true, policy });
      } catch (error) {
        return json({ error: "invalid_policy", detail: String(error?.message || "invalid input") }, 400);
      }
    }

    return json({ error: "not_found" }, 404);
  }
};
