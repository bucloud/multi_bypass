export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname !== "/api/v1/nodes") {
      return new Response("Not Found", { status: 404 });
    }

    const auth = request.headers.get("Authorization");
    if (auth !== `Bearer ${env.API_SECRET}`) {
      return new Response("Unauthorized", { status: 401 });
    }

    const configJson = await env.VPN_KV.get("node_list_v1");
    if (!configJson) {
      return new Response(
        JSON.stringify({
          nodes: [
            {
              id: "sg-01",
              name: "Singapore Multi-Channel",
              wg_endpoints: ["1.2.3.4:51820", "1.2.3.4:51821"],
              wg_pubkey: "REPLACE_WITH_SERVER_WG_PUBKEY",
              h2_fallback: "https://sg-h2.example.com:443",
              auth_token: "demo-token"
            }
          ]
        }),
        { headers: { "Content-Type": "application/json; charset=utf-8" } }
      );
    }

    return new Response(configJson, {
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        "Cache-Control": "public, max-age=60"
      }
    });
  }
};
