/**
 * Aquiles API client.
 *
 * Thin, typed wrapper over the control-plane HTTP API (internal/control/server.go).
 * The task console calls this; this routes to the HTTP API. Every call is just
 * a fetch — all enforcement (scope, rate limiting, intercept rules) lives
 * server-side, so the client cannot bypass it.
 */

export type Severity = "info" | "low" | "medium" | "high" | "critical";

export type TaskState =
  | "pending"
  | "planning"
  | "running"
  | "completed"
  | "failed"
  | "cancelled";

export interface Rule {
  pattern: string;
  allow: boolean;
  ports?: number[];
  note?: string;
}

export interface Engagement {
  id: string;
  client: string;
  authorization: string;
  not_before?: string;
  not_after?: string;
  rules: Rule[];
}

export interface Step {
  at: string;
  tool: string;
  summary: string;
}

export interface TaskRecord {
  id: string;
  objective: string;
  target: string;
  state: TaskState;
  steps: Step[];
  finding_ids?: string[];
  error?: string;
  created_at: string;
  updated_at: string;
}

export interface Finding {
  id: string;
  task_id: string;
  asset_id: string;
  title: string;
  severity: Severity;
  tool: string;
  evidence: string;
  metadata?: Record<string, string>;
  created_at: string;
}

export interface Asset {
  id: string;
  kind: "host" | "service" | "url" | "credential";
  value: string;
  host: string;
  port?: number;
  parent_id?: string;
  attributes?: Record<string, string>;
  finding_ids?: string[];
  first_seen: string;
}

export interface Stats {
  assets: number;
  tasks: number;
  findings: number;
  findings_by_severity: Record<Severity, number>;
  frontier_pending: number;
}

export class AquilesApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
    this.name = "AquilesApiError";
  }
}

export class AquilesClient {
  constructor(private baseUrl = "http://localhost:8787") {}

  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const res = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers: body ? { "Content-Type": "application/json" } : undefined,
      body: body ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    const data = text ? JSON.parse(text) : undefined;
    if (!res.ok) {
      const msg = (data && (data as { error?: string }).error) || res.statusText;
      throw new AquilesApiError(res.status, msg);
    }
    return data as T;
  }

  health(): Promise<{ status: string; service: string }> {
    return this.request("GET", "/healthz");
  }

  loadEngagement(e: Engagement): Promise<{ engagement: string; status: string }> {
    return this.request("POST", "/v1/engagement", e);
  }

  getEngagement(): Promise<Engagement> {
    return this.request("GET", "/v1/engagement");
  }

  startTask(objective: string, target: string): Promise<{ task_id: string }> {
    return this.request("POST", "/v1/tasks", { objective, target });
  }

  listTasks(): Promise<TaskRecord[]> {
    return this.request("GET", "/v1/tasks");
  }

  getTask(id: string): Promise<TaskRecord> {
    return this.request("GET", `/v1/tasks/${encodeURIComponent(id)}`);
  }

  cancelTask(id: string): Promise<{ task_id: string; status: string }> {
    return this.request("DELETE", `/v1/tasks/${encodeURIComponent(id)}`);
  }

  launchCampaign(
    name: string,
    objective: string,
    targets: string[],
  ): Promise<{ campaign: unknown; skipped?: string[] }> {
    return this.request("POST", "/v1/campaigns", { name, objective, targets });
  }

  findings(minSeverity: Severity = "info"): Promise<Finding[]> {
    return this.request("GET", `/v1/findings?min_severity=${minSeverity}`);
  }

  assets(): Promise<Asset[]> {
    return this.request("GET", "/v1/assets");
  }

  stats(): Promise<Stats> {
    return this.request("GET", "/v1/stats");
  }
}
