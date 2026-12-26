// Zero-dependency ESM TypeScript/JavaScript SDK for bastion-vm (v1.0.0).

export const VERSION = "1.0.0";

export class BastionClient {
  constructor({ baseUrl, bearerToken = "", tenantId = "default", timeoutMs = 5000 }) {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.bearerToken = bearerToken;
    this.tenantId = tenantId;
    this.timeoutMs = timeoutMs;
  }

  async _req(method, path, body = undefined) {
    const headers = { "X-Bastion-Tenant": this.tenantId };
    if (this.bearerToken) headers["Authorization"] = `Bearer ${this.bearerToken}`;
    if (body !== undefined) headers["Content-Type"] = "application/json";
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), this.timeoutMs);
    try {
      const resp = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers,
        body: body !== undefined ? JSON.stringify(body) : undefined,
        signal: ctrl.signal,
      });
      return await resp.json();
    } finally {
      clearTimeout(timer);
    }
  }

  health() { return this._req("GET", "/health"); }
  verify(payload) { return this._req("POST", "/v1/verify", payload); }
  verifyMcp(toolName, description, inputSchema = "{}") {
    return this._req("POST", "/v1/mcp", { tool_name: toolName, description, inputSchema });
  }
  simulate(scenario) { return this._req("POST", "/v1/simulate", { scenario }); }
  listPacks() { return this._req("GET", "/v1/packs"); }
  meteringStatement() { return this._req("GET", "/v1/metering/statement"); }
  verifyZkRange(amount, maxLimit, context = "ts-sdk") {
    return this._req("POST", "/v1/zk/verify", { amount, max_limit: maxLimit, context });
  }
}
