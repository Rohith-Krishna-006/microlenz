import { config } from '@microlenz/config';
import { getAccessToken } from '@microlenz/auth';

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
    this.name = 'ApiError';
  }
}

export const isApiConfigured = (): boolean => config.apiBaseUrl.length > 0;

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  if (!isApiConfigured()) throw new ApiError(0, 'VITE_API_BASE_URL is not set');
  const token = await getAccessToken();
  const res = await fetch(config.apiBaseUrl + path, {
    method,
    headers: {
      Accept: 'application/json',
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    // Prefer the backend's own explanation (FastAPI "detail") over a bare status code.
    let detail = '';
    try {
      const body = await res.json();
      detail = typeof body?.detail === 'string' ? body.detail
        : Array.isArray(body?.detail) ? body.detail.map((d: any) => d?.msg).filter(Boolean).join('; ') : '';
    } catch { /* not JSON */ }
    throw new ApiError(res.status, detail || `${method} ${path} failed (${res.status})`);
  }
  return res.status === 204 ? (undefined as T) : ((await res.json()) as T);
}

export const api = {
  get: <T>(path: string) => request<T>('GET', path),
  post: <T>(path: string, body?: unknown) => request<T>('POST', path, body),
  put: <T>(path: string, body?: unknown) => request<T>('PUT', path, body),
  patch: <T>(path: string, body?: unknown) => request<T>('PATCH', path, body),
  delete: <T>(path: string) => request<T>('DELETE', path),
};

/** Backend endpoints the analyst workspace reads from. */
export const endpoints = {
  workspace: '/analyst/workspace',
  notifications: '/analyst/notifications',
  overview: '/soc/overview',
  auditLog: '/analyst/audit-log',
} as const;
