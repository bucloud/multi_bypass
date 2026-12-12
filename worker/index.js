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

    // 1. 获取多节点列表：KV 仅管理中心化 node_list_v1，Worker 主动向各节点拉取实时状态/公钥并缓存
    if (url.pathname === "/api/v1/nodes" && request.method === "GET") {
      const nodes = await loadNodeList(kv);
      if (!nodes.length) {
        return jsonResp({ error: "KV 中未找到 node_list_v1" }, 404);
      }

      const enriched = await Promise.all(
        nodes.map(async (node) => {
          const out = { ...node };
          const adminUrl = (node.admin_url || "").replace(/\/+$/, "");
          const adminTok = node.admin_token || "";

          // 绝不向客户端暴露 Worker<->VPS 的管理地址与管理 Token
          delete out.admin_url;
          delete out.admin_token;

          if (adminUrl && adminTok) {
            const st = await fetchAndCacheNodeStatus(kv, node.id, adminUrl, adminTok);
            if (st) {
              if (st.wg_pubkey) out.wg_pubkey = st.wg_pubkey;
              out.total_rx_bytes = st.total_rx_bytes ?? 0;
              out.total_tx_bytes = st.total_tx_bytes ?? 0;
              out.active_peers = st.active_peers ?? 0;
            }
          }
          return out;
        })
      );

      return new Response(JSON.stringify({ nodes: enriched }), {
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "public, max-age=30"
        }
      });
    }

    // 2. 管理员汇总接口：实时查看各节点流量与 Peer 详情
    if (url.pathname === "/api/v1/admin/stats" && request.method === "GET") {
      const nodes = await loadNodeList(kv);
      const stats = await Promise.all(
        nodes.map(async (node) => {
          const adminUrl = (node.admin_url || "").replace(/\/+$/, "");
          const adminTok = node.admin_token || "";
          if (!adminUrl || !adminTok) {
            return { id: node.id, name: node.name, managed: false };
          }
          const st = await fetchAndCacheNodeStatus(kv, node.id, adminUrl, adminTok, true);
          return { id: node.id, name: node.name, managed: true, ...(st || { error: "unreachable" }) };
        })
      );
      return jsonResp({ nodes: stats });
    }

    // 3. 按 node_id 精确领取 Peer 槽位（支持多节点独立动态分配 + 静态 KV 兼容）
    if (url.pathname === "/api/v1/lease" && request.method === "POST") {
      const body = await request.json().catch(() => ({}));
      const rawNodeId = (body.node_id || "").toString().trim();
      const deviceId = (body.device_id || "default").toString().trim();

      const nodes = await loadNodeList(kv);
      let targetNode = null;
      if (rawNodeId) {
        targetNode = nodes.find((n) => n.id === rawNodeId);
        if (!targetNode && nodes.length > 0) {
          return jsonResp({ error: `节点不存在: ${rawNodeId}` }, 404);
        }
      } else {
        targetNode = nodes[0] || null;
      }

      const nodeId = (targetNode && targetNode.id) || rawNodeId || "sg_01";
      const adminUrl = ((targetNode && targetNode.admin_url) || "").replace(/\/+$/, "");
      const adminTok = (targetNode && targetNode.admin_token) || "";

      const leaseKey = `lease_${nodeId}_${deviceId}`;
      const vpsLeaseKey = `vps_lease_${nodeId}_${deviceId}`;
      let vpsLeaseErr = "";
      if (adminUrl && adminTok) {
        const cached = await kv.get(vpsLeaseKey);
        if (cached) {
          try {
            const parsedCached = JSON.parse(cached);
            if (parsedCached && parsedCached.client_ip && parsedCached.client_privkey) {
              return new Response(cached, { headers: { "Content-Type": "application/json; charset=utf-8" } });
            }
          } catch (_) {}
        }
        try {
          const resp = await fetch(`${adminUrl}/admin/lease`, {
            method: "POST",
            headers: {
              "Authorization": `Bearer ${adminTok}`,
              "Content-Type": "application/json"
            },
            body: JSON.stringify({ device_id: deviceId }),
            signal: AbortSignal.timeout(5000)
          });
          if (resp.ok) {
            const leaseJson = await resp.text();
            try {
              const parsedLease = JSON.parse(leaseJson);
              if (parsedLease && parsedLease.client_ip && parsedLease.client_privkey) {
                await kv.put(vpsLeaseKey, leaseJson, { expirationTtl: 300 });
              }
            } catch (_) {}
            return new Response(leaseJson, {
              headers: { "Content-Type": "application/json; charset=utf-8" }
            });
          }
          const errTxt = (await resp.text()).slice(0, 160);
          vpsLeaseErr = `VPS /admin/lease HTTP ${resp.status}: ${errTxt}`;
        } catch (e) {
          vpsLeaseErr = `VPS /admin/lease 请求异常: ${e && e.message ? e.message : e}`;
        }
      }

      // 兼容回退：静态 KV Peer 池（仅当指定 sg_01 时才兜底旧 key，避免多节点串台）
      const candidateKeys = [
        `peers_${nodeId}`,
        nodeId,
        nodeId.replace(/-/g, "_"),
        nodeId.replace(/-/g, "")
      ];
      if (nodeId === "sg_01" || nodeId === "sg01") {
        candidateKeys.push("sg_01", "sg01");
      }
      let rawPool = null;
      for (const k of candidateKeys) {
        rawPool = await kv.get(k);
        if (rawPool) break;
      }
      if (!rawPool) {
        if (vpsLeaseErr) return jsonResp({ error: vpsLeaseErr }, 502);
        return jsonResp({ error: `节点 ${nodeId} 未配置 admin_url 且 KV 无静态 Peer 池` }, 404);
      }

      const parsed = JSON.parse(rawPool);
      const peers = Array.isArray(parsed) ? parsed : (parsed.peers || []);
      if (!peers.length) {
        return jsonResp({ error: `节点 ${nodeId} Peer 池为空` }, 500);
      }

      const existingRaw = await kv.get(leaseKey);
      if (existingRaw) {
        try {
          const existing = JSON.parse(existingRaw);
          const peer = peers[existing.slot];
          if (peer) {
            const ip4 = peer.client_ip || peer.address || peer.ip || `10.172.96.${existing.slot + 2}/24`;
            return jsonResp({
              node_id: nodeId,
              slot: existing.slot,
              client_ip: ip4,
              client_ipv6: peer.client_ipv6 || peer.ipv6 || peer.address_v6 || deriveIpv6(ip4, existing.slot, targetNode && targetNode.wg_subnet6),
              client_privkey: peer.client_privkey || peer.private_key || peer.privkey
            });
          }
        } catch (_) {}
      }

      let hash = 0;
      for (let i = 0; i < deviceId.length; i++) {
        hash = ((hash << 5) - hash + deviceId.charCodeAt(i)) | 0;
      }
      const slot = Math.abs(hash) % peers.length;
      const peer = peers[slot];
      try {
        await kv.put(leaseKey, JSON.stringify({ slot, ts: Date.now() }), { expirationTtl: 600 });
      } catch (_) {}
      const ip4 = peer.client_ip || peer.address || peer.ip || `10.172.96.${slot + 2}/24`;
      return jsonResp({
        node_id: nodeId,
        slot,
        client_ip: ip4,
        client_ipv6: peer.client_ipv6 || peer.ipv6 || peer.address_v6 || deriveIpv6(ip4, slot, targetNode && targetNode.wg_subnet6),
        client_privkey: peer.client_privkey || peer.private_key || peer.privkey
      });
    }

    // 4. 下发精选白名单/代理路由段配置（优先读取 KV routes_presets_v1，未配置则返回内置精选路由）
    if (url.pathname === "/api/v1/routes" && request.method === "GET") {
      const rawCustom = await kv.get("routes_presets_v1");
      if (rawCustom) {
        try {
          const parsed = JSON.parse(rawCustom);
          if (parsed && Array.isArray(parsed.presets)) {
            return new Response(JSON.stringify(parsed), {
              headers: {
                "Content-Type": "application/json; charset=utf-8",
                "Cache-Control": "public, max-age=300"
              }
            });
          }
        } catch (_) {}
      }

      const defaultRoutes = {
        updated_at: "2026-12-12T00:00:00Z",
        presets: [
          {
            id: "curated_whitelist",
            name: "精选直连白名单 (内网/CN常用段+域名)",
            target: "whitelist",
            cidrs: [
              "10.0.0.0/8",
              "100.64.0.0/10",
              "127.0.0.0/8",
              "172.16.0.0/12",
              "192.168.0.0/16",
              "223.5.5.5/32",
              "223.6.6.6/32",
              "119.29.29.29/32",
              "114.114.114.114/32",
              "180.76.76.76/32",
              "110.242.68.0/24",
              "36.152.44.0/24",
              "39.156.66.0/24",
              "182.61.200.0/24",
              "111.13.0.0/16",
              "120.232.0.0/16",
              "183.2.172.0/24",
              "183.47.101.0/24",
              "113.96.0.0/16",
              "119.147.0.0/16",
              "101.226.0.0/16",
              "140.207.0.0/16"
            ],
            domains: [
              "cn",
              "qq.com",
              "weixin.qq.com",
              "wechat.com",
              "taobao.com",
              "tmall.com",
              "alicdn.com",
              "alipay.com",
              "jd.com",
              "360buyimg.com",
              "baidu.com",
              "bdstatic.com",
              "bilibili.com",
              "hdslb.com",
              "163.com",
              "126.com",
              "douyin.com",
              "bytedance.com",
              "xiaohongshu.com",
              "meituan.com"
            ]
          },
          {
            id: "curated_tunnel",
            name: "精选代理路由段 (Cloudflare/Telegram/AI)",
            target: "tunnel",
            cidrs: [
              "1.1.1.0/24",
              "1.0.0.0/24",
              "104.16.0.0/12",
              "172.64.0.0/13",
              "91.108.4.0/22",
              "91.108.8.0/22",
              "91.108.12.0/22",
              "91.108.16.0/22",
              "91.108.20.0/22",
              "91.108.56.0/22",
              "149.154.160.0/20",
              "140.82.112.0/20",
              "192.30.252.0/22",
              "185.199.108.0/22"
            ],
            domains: [
              "openai.com",
              "chatgpt.com",
              "claude.ai",
              "anthropic.com",
              "github.com",
              "githubusercontent.com",
              "telegram.org",
              "t.me",
              "google.com",
              "googleapis.com",
              "youtube.com"
            ]
          }
        ]
      };
      return new Response(JSON.stringify(defaultRoutes), {
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "public, max-age=300"
        }
      });
    }

    return new Response("Not Found", { status: 404 });
  }
};

async function loadNodeList(kv) {
  const raw = await kv.get("node_list_v1");
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : (parsed.nodes || []);
  } catch (_) {
    return [];
  }
}

async function fetchAndCacheNodeStatus(kv, nodeId, adminUrl, adminTok, bypassCache = false) {
  const cacheKey = `node_status_cache_${nodeId}`;
  if (!bypassCache) {
    const cached = await kv.get(cacheKey);
    if (cached) {
      try {
        return JSON.parse(cached);
      } catch (_) {}
    }
  }
  try {
    const resp = await fetch(`${adminUrl}/admin/status`, {
      headers: { "Authorization": `Bearer ${adminTok}` },
      signal: AbortSignal.timeout(3500)
    });
    if (!resp.ok) return null;
    const data = await resp.json();
    try {
      await kv.put(cacheKey, JSON.stringify(data), { expirationTtl: 60 });
    } catch (_) {}
    return data;
  } catch (_) {
    return null;
  }
}

function jsonResp(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" }
  });
}

function deriveIpv6(clientIp, slot, subnet6) {
  const prefix = (subnet6 || "").trim().replace(/:+$/, "");
  if (!prefix) return "";
  const ip = (clientIp || "").split("/")[0];
  const last = parseInt(ip.split(".").pop(), 10);
  const host = Number.isFinite(last) && last >= 2 && last <= 254 ? last : (slot + 2);
  return `${prefix}::${host}/64`;
}
