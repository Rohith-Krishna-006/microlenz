const env = import.meta.env;

export const config = {
  useMockData: false,
  apiBaseUrl: (env.VITE_API_BASE_URL || 'http://127.0.0.1:8100/v1').replace(/\/$/, ''),
  defaultAnalystName: env.VITE_DEFAULT_ANALYST_NAME || 'Analyst',
  appName: 'MicrolenZ',
} as const;

export type AppConfig = typeof config;
export const USE_MOCK_DATA = config.useMockData;