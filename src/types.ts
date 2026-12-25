export interface NostrEvent {
  id: string;
  pubkey: string;
  created_at: number;
  kind: number;
  tags: string[][];
  content: string;
  sig: string;
}

export interface Filter {
  ids?: string[];
  authors?: string[];
  kinds?: number[];
  since?: number;
  until?: number;
  limit?: number;
  "#e"?: string[];
  "#p"?: string[];
  locapeer_page?: { before?: HistoryCursor };
  // Set by the relay, never parsed from a client: kinds this filter must not
  // match (gift wraps the connection may not read).
  excludeKinds?: number[];
  [key: string]: unknown;
}

export interface HistoryCursor {
  created_at: number;
  id: string;
}

export interface Subscription {
  id: string;
  filters: Filter[];
  // Serialized size of `filters`, counted against the connection's budget.
  bytes: number;
  // Set while this subscription's stream waits to send: ends that wait.
  cancelWait?: () => void;
}
