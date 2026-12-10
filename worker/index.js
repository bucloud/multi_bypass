export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const auth = request.headers.get("Authorization");
    if (env.API_SECRET && auth !== `Bearer ${env.API_SECRET}`) {
      return new Response("Unauthorized", { status: 401 });
    }

    const kv = env.VPN_KV || env.wg_peers_sg;
    if (!kv) {
      return jsonResp({ error: "未绑定 KV (请检查 VPN_KV 或 wg_peers_sg 变量)" }, 500);
    }

    if (url.pathname === "/api/v1/nodes" && request.method === "GET") {
      const configJson = await kv.get("node_list_v1");
      if (!configJson) {
        return jsonResp({ error: "KV 中未找到 node_list_v1" }, 404);
      }
      return new Response(configJson, {
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "public, max-age=30"
        }
      });
    }

    if (url.pathname === "/api/v1/lease" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const nodeId = (body.node_id || "sg_01").toString();
      const deviceId = (body.device_id || "default").toString();

      const candidateKeys = [
        `peers_${nodeId}`,
        nodeId,
        nodeId.replace(/-/g, "_"),
        nodeId.replace(/-/g, ""),
        "sg_01",
        "sg01"
      ];
      let rawPool = null;
      for (const k of candidateKeys) {
        rawPool = await kv.get(k);
        if (rawPool) break;
      }
      if (!rawPool) {
        return jsonResp({ error: `未找到 Peer 池 (${candidateKeys.join(",")})` }, 404);
      }

      const parsed = JSON.parse(rawPool);
      const peers = Array.isArray(parsed) ? parsed : (parsed.peers || []);
      if (!peers.length) {
        return jsonResp({ error: "Peer 池为空" }, 500);
      }

      const leaseKey = `lease_${nodeId}_${deviceId}`;
      const existingRaw = await kv.get(leaseKey);
      if (existingRaw) {
        const existing = JSON.parse(existingRaw);
        const peer = peers[existing.slot];
        if (peer) {
          return jsonResp({
            slot: existing.slot,
            client_ip: peer.client_ip || peer.address || peer.ip || `10.172.96.${existing.slot + 2}/24`,
            client_ipv6: peer.client_ipv6 || peer.ipv6 || peer.address_v6 || deriveIpv6(peer.client_ip || peer.address || peer.ip, existing.slot),
            client_privkey: peer.client_privkey || peer.private_key || peer.privkey
          });
        }
      }

      let hash = 0;
      for (let i = 0; i < deviceId.length; i++) {
        hash = ((hash << 5) - hash + deviceId.charCodeAt(i)) | 0;
      }
      const slot = Math.abs(hash) % peers.length;
      const peer = peers[slot];

      try {
        await kv.put(leaseKey, JSON.stringify({ slot, ts: Date.now() }), {
          expirationTtl: 600
        });
      } catch (_) {}

      return jsonResp({
        slot,
        client_ip: peer.client_ip || peer.address || peer.ip || `10.172.96.${slot + 2}/24`,
        client_ipv6: peer.client_ipv6 || peer.ipv6 || peer.address_v6 || deriveIpv6(peer.client_ip || peer.address || peer.ip, slot),
        client_privkey: peer.client_privkey || peer.private_key || peer.privkey
      });
    }

    return new Response("Not Found", { status: 404 });
  }
};

function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" }
  });
}

function deriveIpv6(clientIp, slot) {
  const ip = (clientIp || "").split("/")[0];
  const last = parseInt(ip.split(".").pop(), 10);
  const host = Number.isFinite(last) && last >= 2 && last <= 254 ? last : (slot + 2);
  return `fd00:10:172:96::${host}/64`;
}
