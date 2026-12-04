export interface CurrentUser {
  name: string;
  role: string;
  initials: string;
}

function readSession() {
  try {
    return JSON.parse(
      sessionStorage.getItem("microlenz_session") || "null"
    );
  } catch {
    return null;
  }
}

export function getCurrentUser(): CurrentUser {
  const session = readSession();
  const name = session?.user?.name || "Analyst";

  return {
    name,
    role: "SOC Analyst",
    initials: name.charAt(0).toUpperCase()
  };
}

type TokenProvider = () => Promise<string | null>;

let tokenProvider: TokenProvider = async () =>
  readSession()?.access_token || null;

export function setTokenProvider(
  provider: TokenProvider
): void {
  tokenProvider = provider;
}

export function getAccessToken(): Promise<string | null> {
  return tokenProvider();
}

export function signOut(): void {
  sessionStorage.removeItem("microlenz_session");
  window.location.replace("/signin");
}