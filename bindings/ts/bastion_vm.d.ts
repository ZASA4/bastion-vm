// Zero-dependency TypeScript declarations for bastion-vm (v1.0.0).

export const VERSION: "1.0.0";

export interface BastionClientOptions {
  baseUrl: string;
  bearerToken?: string;
  tenantId?: string;
  timeoutMs?: number;
}

export interface VerifyResponse {
  verdict: "ALLOW" | "DENY" | "REQUIRE_APPROVAL";
  version?: string;
  error?: string;
}

export interface CompliancePack {
  pack_id: number;
  name: string;
  standard_ref: string;
  redundant_count: number;
  conflict_free: boolean;
}

export interface MeteringStatement {
  tenant: string;
  records: number;
  total_cost_usd: string;
  cloud_equiv_usd: string;
  roi_savings_usd: string;
  sig_ed25519: string;
  verified?: boolean;
}

export interface ZkVerifyResponse {
  verified: boolean;
  max_limit: number;
  amount_disclosed: boolean;
  error?: string;
}

export declare class BastionClient {
  constructor(opts: BastionClientOptions);
  health(): Promise<Record<string, unknown>>;
  verify(payload: Record<string, unknown>): Promise<VerifyResponse>;
  verifyMcp(toolName: string, description: string, inputSchema: string): Promise<VerifyResponse>;
  simulate(scenario: string): Promise<Record<string, unknown>>;
  listPacks(): Promise<{ version: string; packs: CompliancePack[] }>;
  meteringStatement(): Promise<MeteringStatement>;
  verifyZkRange(amount: number, maxLimit: number, context?: string): Promise<ZkVerifyResponse>;
  scanMedia(rawBytes: Uint8Array): Promise<Record<string, unknown>>;
  scanModel(rawBytes: Uint8Array, fmt?: "pickle" | "safetensors" | "gguf"): Promise<Record<string, unknown>>;
  grpcExtProc(grpcFrameBytes: Uint8Array): Promise<{ status: number; body: Uint8Array }>;
}
