// src/pages/SignIn.tsx
// Stack: React + TS, React Router, TanStack Query, Zustand, Tailwind, shadcn/ui, MSAL (Microsoft Entra ID)
// Everything environment-specific comes from VITE_* variables (see .env.example).
import {
  Component, useEffect, useRef, useState,
  type FormEvent, type InputHTMLAttributes, type ReactNode, type RefObject,
} from "react";
import { Navigate, useLocation, useNavigate, useSearchParams } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import { PublicClientApplication } from "@azure/msal-browser";
import { create } from "zustand";
import { Briefcase, Check, Circle, Eye, EyeOff, Lock, Mail, User, type LucideIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

/* ───────── config (all from env) ───────── */
const env = import.meta.env;
const productName = "MicrolenZ";
export const authConfig = {
  clientId: env.VITE_ENTRA_CLIENT_ID as string,
  authority: `https://login.microsoftonline.com/${env.VITE_ENTRA_TENANT_ID}`,
  scopes: String(env.VITE_ENTRA_API_SCOPE ?? "").split(" ").filter(Boolean),
  apiBase: (env.VITE_API_BASE_URL ?? "") as string, // e.g. https://api.example.com
  signInPath: (env.VITE_SIGNIN_PATH ?? "/signin") as string,
  afterLoginPath: (env.VITE_AFTER_LOGIN_PATH ?? "/app") as string,
  devBypass: env.VITE_DEV_AUTH_BYPASS === "true", // local dev only: skips Microsoft sign-in
  signInTagline: (env.VITE_SIGNIN_TAGLINE ?? `Sign in to ${productName}`) as string,
  signUpTagline: (env.VITE_SIGNUP_TAGLINE ?? `Create your ${productName} account`) as string,
};

export const msal = new PublicClientApplication({
  auth: {
    clientId: authConfig.clientId || "00000000-0000-0000-0000-000000000000",
    authority: authConfig.authority,
    redirectUri: window.location.origin + authConfig.signInPath,
  },
  cache: { cacheLocation: "sessionStorage" },
});

/* ───────── session store (use anywhere, incl. the landing page) ───────── */
export type SessionUser = { id: string; email: string; name: string; roles: string[] };
type Session = {
  user: SessionUser | null;
  token: string | null;
  set: (user: SessionUser, token: string) => void;
  clear: () => void;
};
export const useSession = create<Session>((set) => ({
  user: null,
  token: null,
  set: (user, token) => set({ user, token }),
  clear: () => set({ user: null, token: null }),
}));

export async function signOut() {
  useSession.getState().clear();
  if (authConfig.devBypass) { window.location.href = "/"; return; }
  await msal.initialize();
  if (msal.getAllAccounts().length) await msal.logoutRedirect({ postLogoutRedirectUri: window.location.origin });
  else window.location.href = "/";
}

/** Wrap protected routes: <Route element={<RequireAuth roles={["Admin"]}/>}> … */
export function RequireAuth({ children, roles }: { children: ReactNode; roles?: string[] }) {
  const { user } = useSession();
  const loc = useLocation();
  if (!user)
    return <Navigate to={`${authConfig.signInPath}?next=${encodeURIComponent(loc.pathname + loc.search)}`} replace />;
  if (roles?.length && !roles.some((r) => user.roles.includes(r))) return <Navigate to="/" replace />;
  return <>{children}</>;
}

/* ───────── API ───────── */
type TokenOut = { access_token: string; user: SessionUser };
type Policy = { min_length: number; require_upper: boolean; require_lower: boolean; require_digit: boolean; require_special: boolean };

async function authApi<T>(path: string, opts: { body?: unknown; token?: string } = {}): Promise<T> {
  const r = await fetch(`${authConfig.apiBase}/v1/auth${path}`, {
    method: opts.body ? "POST" : "GET",
    headers: {
      ...(opts.body ? { "Content-Type": "application/json" } : {}),
      ...(opts.token ? { Authorization: `Bearer ${opts.token}` } : {}),
    },
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) {
    const d = (data as { detail?: unknown }).detail;
    throw new Error(
      Array.isArray(d)
        ? d.map((x: { msg?: string }) => String(x.msg).replace(/^Value error, /, "")).join(" ")
        : typeof d === "string" ? d : "Something went wrong. Try again.",
    );
  }
  return data as T;
}

function passwordRules(p: Policy | undefined, pw: string, confirm: string) {
  const rules: { ok: boolean; label: string }[] = [];
  if (!p) return rules;
  rules.push({ ok: pw.length >= p.min_length, label: `At least ${p.min_length} characters` });
  if (p.require_upper) rules.push({ ok: /[A-Z]/.test(pw), label: "One uppercase letter" });
  if (p.require_lower) rules.push({ ok: /[a-z]/.test(pw), label: "One lowercase letter" });
  if (p.require_digit) rules.push({ ok: /\d/.test(pw), label: "One number" });
  if (p.require_special) rules.push({ ok: /[^A-Za-z0-9]/.test(pw), label: "One special character" });
  rules.push({ ok: pw.length > 0 && pw === confirm, label: "Passwords match" });
  return rules;
}

/* ───────── logo (your exact artwork; swap the file or set VITE_LOGO_URL) ───────── */
const logoUrl = "/MicrolenZ.webp";
function Logo() {
  return <img src={logoUrl} alt="Microlenz" className="mx-auto block h-[58px] w-auto select-none" draggable={false} />;
}

/* ───────── form fields ───────── */
const inputCls = "h-10 border-[#D6DFEF] pl-9 text-sm text-[#0B1B3F] focus-visible:ring-[#0A8FDC]/30";
const iconCls = "pointer-events-none absolute left-3 top-1/2 h-[17px] w-[17px] -translate-y-1/2 text-[#6B7C9C]";
const labelCls = "text-sm font-medium text-[#0B1B3F]";

function Field({ id, label, icon: Icon, trailing, className, ...rest }:
  { id: string; label: string; icon: LucideIcon; trailing?: ReactNode } & InputHTMLAttributes<HTMLInputElement>) {
  return (
    <div className="space-y-1.5">
      <Label htmlFor={id} className={labelCls}>{label}</Label>
      <div className="relative">
        <Icon className={iconCls} />
        <Input id={id} className={`${inputCls} ${trailing ? "pr-10" : ""} ${className ?? ""}`} {...rest} />
        {trailing}
      </div>
    </div>
  );
}

function PasswordField({ id, label, ...rest }: { id: string; label: string } & InputHTMLAttributes<HTMLInputElement>) {
  const [show, setShow] = useState(false);
  return (
    <Field
      id={id} label={label} icon={Lock} type={show ? "text" : "password"}
      trailing={
        <button
          type="button" onClick={() => setShow((s) => !s)} aria-label={show ? "Hide password" : "Show password"}
          className="absolute right-1.5 top-1/2 grid h-7 w-7 -translate-y-1/2 place-items-center rounded-md text-[#6B7C9C] hover:bg-[#EEF3FB]"
        >
          {show ? <EyeOff className="h-[17px] w-[17px]" /> : <Eye className="h-[17px] w-[17px]" />}
        </button>
      }
      {...rest}
    />
  );
}

const MicrosoftMark = () => (
  <svg viewBox="0 0 24 24" className="h-[18px] w-[18px]" aria-hidden="true">
    <path fill="#F25022" d="M2 2h9.5v9.5H2z" /><path fill="#7FBA00" d="M12.5 2H22v9.5h-9.5z" />
    <path fill="#00A4EF" d="M2 12.5h9.5V22H2z" /><path fill="#FFB900" d="M12.5 12.5H22V22h-9.5z" />
  </svg>
);

/* ───────── animated network background ───────── */
function useNetworkBg(ref: RefObject<HTMLCanvasElement>) {
  useEffect(() => {
    const cv = ref.current!, ctx = cv.getContext("2d")!;
    const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
    const LINK = 140, REACH = 190, PULL = 0.018, PARA = 38;
    const mouse = { x: -9999, y: -9999, on: false }, off = { x: 0, y: 0 }, tgt = { x: 0, y: 0 };
    type Dot = { x: number; y: number; z: number; vx: number; vy: number; ph: number; sx: number; sy: number };
    let W = 0, H = 0, raf = 0, P: Dot[] = [];

    const sp = document.createElement("canvas");
    sp.width = sp.height = 64;
    const sc = sp.getContext("2d")!, g = sc.createRadialGradient(32, 32, 0, 32, 32, 32);
    g.addColorStop(0, "rgba(255,255,255,1)"); g.addColorStop(0.18, "rgba(150,205,255,.95)");
    g.addColorStop(0.45, "rgba(50,120,255,.35)"); g.addColorStop(1, "rgba(30,80,255,0)");
    sc.fillStyle = g; sc.fillRect(0, 0, 64, 64);

    const size = () => {
      const d = Math.min(devicePixelRatio || 1, 2);
      W = innerWidth; H = innerHeight;
      cv.width = W * d; cv.height = H * d; ctx.setTransform(d, 0, 0, d, 0, 0);
      P = Array.from({ length: Math.min(150, Math.round((W * H) / 9500)) }, () => ({
        x: Math.random() * W, y: Math.random() * H, z: 0.35 + Math.random() * 0.65,
        vx: (Math.random() - 0.5) * 0.45, vy: (Math.random() - 0.5) * 0.45, ph: Math.random() * 6.28, sx: 0, sy: 0,
      }));
    };

    const draw = (t: number) => {
      ctx.clearRect(0, 0, W, H);
      if (mouse.on) { tgt.x = (mouse.x / W - 0.5) * -PARA; tgt.y = (mouse.y / H - 0.5) * -PARA; } else tgt.x = tgt.y = 0;
      off.x += (tgt.x - off.x) * 0.05; off.y += (tgt.y - off.y) * 0.05;
      ctx.globalCompositeOperation = "lighter";
      for (const p of P) {
        if (!reduce) {
          p.x += p.vx; p.y += p.vy;
          if (p.x < -30) p.x = W + 30; else if (p.x > W + 30) p.x = -30;
          if (p.y < -30) p.y = H + 30; else if (p.y > H + 30) p.y = -30;
          if (mouse.on) {
            const dx = mouse.x - (p.x + off.x * p.z), dy = mouse.y - (p.y + off.y * p.z), d = Math.hypot(dx, dy);
            if (d < REACH && d > 1) { const f = (1 - d / REACH) * PULL * (d > 60 ? 1 : -2); p.x += dx * f; p.y += dy * f; }
          }
        }
        p.sx = p.x + off.x * p.z * 1.6; p.sy = p.y + off.y * p.z * 1.6;
      }
      ctx.lineCap = "round";
      for (let i = 0; i < P.length; i++) {
        const a = P[i];
        for (let j = i + 1; j < P.length; j++) {
          const b = P[j], d = Math.hypot(a.sx - b.sx, a.sy - b.sy);
          if (d < LINK) {
            const z = Math.min(a.z, b.z);
            ctx.strokeStyle = `rgba(110,175,255,${(1 - d / LINK) * 0.5 * z + 0.04})`;
            ctx.lineWidth = 0.6 + z * 0.7;
            ctx.beginPath(); ctx.moveTo(a.sx, a.sy); ctx.lineTo(b.sx, b.sy); ctx.stroke();
          }
        }
        if (mouse.on) {
          const md = Math.hypot(a.sx - mouse.x, a.sy - mouse.y);
          if (md < REACH) {
            ctx.strokeStyle = `rgba(170,220,255,${(1 - md / REACH) * 0.75})`; ctx.lineWidth = 1.1;
            ctx.beginPath(); ctx.moveTo(a.sx, a.sy); ctx.lineTo(mouse.x, mouse.y); ctx.stroke();
          }
        }
      }
      for (const p of P) {
        const tw = reduce ? 1 : 0.75 + 0.25 * Math.sin(t / 700 + p.ph), s = (6 + p.z * 16) * tw;
        ctx.globalAlpha = 0.55 + p.z * 0.45; ctx.drawImage(sp, p.sx - s / 2, p.sy - s / 2, s, s);
      }
      if (mouse.on) { ctx.globalAlpha = 0.55; ctx.drawImage(sp, mouse.x - 45, mouse.y - 45, 90, 90); }
      ctx.globalAlpha = 1; ctx.globalCompositeOperation = "source-over";
      if (!reduce) raf = requestAnimationFrame(draw);
    };

    const onMove = (e: PointerEvent) => { mouse.x = e.clientX; mouse.y = e.clientY; mouse.on = true; };
    const onLeave = () => { mouse.on = false; };
    const onResize = () => { size(); if (reduce) draw(0); };
    const onVis = () => { cancelAnimationFrame(raf); if (!document.hidden && !reduce) raf = requestAnimationFrame(draw); };
    addEventListener("resize", onResize); addEventListener("pointermove", onMove);
    document.addEventListener("pointerleave", onLeave); document.addEventListener("visibilitychange", onVis);
    size(); raf = requestAnimationFrame(draw);
    return () => {
      cancelAnimationFrame(raf);
      removeEventListener("resize", onResize); removeEventListener("pointermove", onMove);
      document.removeEventListener("pointerleave", onLeave); document.removeEventListener("visibilitychange", onVis);
    };
  }, [ref]);
}

/* ───────── page ───────── */
function SignInPage() {
  const canvasRef = useRef<HTMLCanvasElement>(null);
  useNetworkBg(canvasRef);
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const setSession = useSession((s) => s.set);

  const [mode, setMode] = useState<"signin" | "signup">("signin");
  const [error, setError] = useState(params.get("error") ?? "");
  const [f, setF] = useState({ first: "", last: "", email: "", role: "", pw: "", confirm: "" });
  const bind = (k: keyof typeof f) => ({
    value: f[k],
    onChange: (e: { target: { value: string } }) => setF((s) => ({ ...s, [k]: e.target.value })),
  });
  const signup = mode === "signup";

  // only allow same-site relative redirects
  const nextParam = params.get("next");
  const next = nextParam && nextParam.startsWith("/") && !nextParam.startsWith("//") ? nextParam : authConfig.afterLoginPath;

  const fail = (e: Error) =>
    setError(e instanceof TypeError ? "Cannot reach the server. Check your connection and try again." : e.message);
  const done = (res: TokenOut) => {
  setSession(res.user, res.access_token);

  sessionStorage.setItem(
    "microlenz_session",
    JSON.stringify(res)
  );

  navigate("/app", { replace: true });
};

  const policy = useQuery({ queryKey: ["auth-policy"], queryFn: () => authApi<Policy>("/policy"), enabled: signup, staleTime: Infinity });
  const roles = useQuery({ queryKey: ["auth-roles"], queryFn: () => authApi<string[]>("/roles"), enabled: signup, staleTime: Infinity });
  const goodPolicy = policy.data && typeof policy.data.min_length === "number" ? policy.data : undefined;
  const rules = passwordRules(goodPolicy, f.pw, f.confirm);
  const roleList = Array.isArray(roles.data) ? roles.data : [];
  const optionsError = signup && (policy.isError || roles.isError) ? "Can't load sign-up options. Make sure the API is running, then switch to Sign in and back to Sign up." : "";

  const login = useMutation({
    mutationFn: () => authApi<TokenOut>("/login", { body: { email: f.email.trim(), password: f.pw } }),
    onSuccess: done, onError: fail,
  });
  const register = useMutation({
    mutationFn: () => authApi<TokenOut>("/register", {
      body: { first_name: f.first.trim(), last_name: f.last.trim(), email: f.email.trim(), role: f.role, password: f.pw, confirm_password: f.confirm },
    }),
    onSuccess: done, onError: fail,
  });
  // Microsoft: ask the API who this Entra token belongs to (creates/updates the user, returns roles)
  const verify = useMutation({
    mutationFn: async (token: string) => ({ user: await authApi<SessionUser>("/me", { token }), access_token: token }),
    onSuccess: done, onError: fail,
  });

  // Finish a Microsoft redirect sign-in, or silently resume an existing Entra session
  useEffect(() => {
    if (authConfig.devBypass) return;
    (async () => {
      try {
        await msal.initialize();
        const res = await msal.handleRedirectPromise();
        const account = res?.account ?? msal.getAllAccounts()[0];
        if (!account) return;
        const tokens = res ?? (await msal.acquireTokenSilent({ account, scopes: authConfig.scopes }));
        verify.mutate(tokens.accessToken);
      } catch {
        /* no usable session: show the form */
      }
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const continueWithMicrosoft = async () => {
    setError("");
    if (authConfig.devBypass) { verify.mutate("dev-token"); return; }
    try {
      await msal.initialize();
      await msal.loginRedirect({ scopes: authConfig.scopes, loginHint: f.email.trim() || undefined });
    } catch {
      setError("Couldn't reach Microsoft sign-in. Check your connection and try again.");
    }
  };

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    setError("");
    if (!signup) {
      if (!f.email.trim() || !f.pw) return setError("Enter your email and password.");
      return login.mutate();
    }
    if (!f.first.trim() || !f.last.trim() || !f.email.trim() || !f.role) return setError("Fill in all the fields.");
    if (rules.length === 0 || rules.some((r) => !r.ok)) return setError("Your password doesn't meet all the rules yet.");
    register.mutate();
  };

  const switchMode = () => { setMode(signup ? "signin" : "signup"); setError(""); setF((s) => ({ ...s, pw: "", confirm: "" })); };
  const busy = login.isPending || register.isPending || verify.isPending;

  return (
    <div className="relative flex min-h-screen items-center justify-center overflow-x-hidden bg-[linear-gradient(160deg,#050a2e,#02030f_70%)] px-5 py-8">
      <div className="pointer-events-none fixed inset-0 bg-[radial-gradient(900px_600px_at_75%_-5%,#1b3fd8_0,transparent_65%),radial-gradient(800px_600px_at_10%_110%,#0a1f8f_0,transparent_60%)]" />
      <canvas ref={canvasRef} aria-hidden="true" className="pointer-events-none fixed inset-0 h-full w-full" />

      <main className="relative z-10 w-full max-w-[448px] rounded-2xl bg-white px-[26px] pb-[26px] pt-[30px] shadow-[0_0_0_1px_rgba(255,255,255,.08),0_24px_70px_rgba(0,10,60,.55),0_0_80px_rgba(40,110,255,.25)] max-[480px]:px-[18px]">
        <Logo />
        <p className="mb-5 mt-3.5 text-center text-sm text-[#566C96]">{signup ? authConfig.signUpTagline : authConfig.signInTagline}</p>

        <form onSubmit={onSubmit} noValidate className="space-y-3.5">
          {signup && (
            <div className="grid grid-cols-2 gap-3">
              <Field id="first" label="First name" icon={User} autoComplete="given-name" placeholder="First name" {...bind("first")} />
              <Field id="last" label="Last name" icon={User} autoComplete="family-name" placeholder="Last name" {...bind("last")} />
            </div>
          )}

          <Field id="email" label={signup ? "Work email" : "Email"} icon={Mail} type="email" autoComplete="email" placeholder="you@company.com" {...bind("email")} />

          {signup && (
            <div className="space-y-1.5">
              <Label htmlFor="role" className={labelCls}>Role</Label>
              <div className="relative">
                <Briefcase className={iconCls} />
                <select id="role" {...bind("role")} className={`${inputCls} w-full appearance-none rounded-md border bg-white pr-3 outline-none focus:border-[#0A8FDC] focus:ring-[3px] focus:ring-[#0A8FDC]/30`}>
                  <option value="" disabled>{roles.isLoading ? "Loading roles…" : "Select your role"}</option>
                  {roleList.map((r) => <option key={r} value={r}>{r}</option>)}
                </select>
              </div>
            </div>
          )}

          <PasswordField id="pw" label="Password" autoComplete={signup ? "new-password" : "current-password"} placeholder="••••••••" {...bind("pw")} />

          {signup && (
            <>
              <PasswordField id="confirm" label="Confirm password" autoComplete="new-password" placeholder="••••••••" {...bind("confirm")} />
              {rules.length > 0 && (
                <ul className="grid grid-cols-2 gap-x-4 gap-y-1.5 rounded-lg bg-[#F3F7FD] px-3 py-2.5" aria-label="Password rules">
                  {rules.map((r) => (
                    <li key={r.label} className={`flex items-center gap-2 text-[13px] ${r.ok ? "text-[#0E8F6A]" : "text-[#566C96]"}`}>
                      {r.ok ? <Check className="h-3.5 w-3.5 flex-none" /> : <Circle className="h-3.5 w-3.5 flex-none" />}
                      {r.label}
                    </li>
                  ))}
                </ul>
              )}
            </>
          )}

          {(error || optionsError) && <div role="alert" className="rounded-lg bg-[#FDECEA] px-3 py-2 text-[13px] text-[#C0392B]">{error || optionsError}</div>}

          <Button type="submit" disabled={busy} className="h-10 w-full bg-[#0A8FDC] text-sm font-semibold text-white hover:bg-[#0879BC] disabled:cursor-wait disabled:opacity-65">
            {busy ? "Please wait…" : signup ? "Create account" : "Sign in"}
          </Button>
        </form>

        <div className="my-[18px] flex items-center gap-3 text-xs text-[#566C96] before:h-px before:flex-1 before:bg-[#D6DFEF] after:h-px after:flex-1 after:bg-[#D6DFEF]">
          or continue with
        </div>
        <Button
          type="button" variant="outline" onClick={continueWithMicrosoft} disabled={busy}
          className="h-10 w-full gap-2.5 border-[#D6DFEF] text-sm font-medium text-[#0B1B3F] hover:border-[#BFCDE6] hover:bg-[#F3F7FD]"
        >
          <MicrosoftMark />Continue with Microsoft
        </Button>

        <p className="mt-5 text-center text-sm text-[#0B1B3F]">
          {signup ? "Already have an account?" : "Don't have an account?"}{" "}
          <button type="button" onClick={switchMode} className="font-medium text-[#0A8FDC] hover:underline">
            {signup ? "Sign in" : "Sign up"}
          </button>
        </p>
      </main>
    </div>
  );
}

/* Shows the real error on screen instead of a blank page */
class Boundary extends Component<{ children: ReactNode }, { err: Error | null }> {
  state = { err: null as Error | null };
  static getDerivedStateFromError(err: Error) { return { err }; }
  render() {
    if (this.state.err)
      return (
        <div className="min-h-screen bg-[#050a2e] p-6 text-white">
          <p className="font-semibold">Something went wrong on this page.</p>
          <pre className="mt-2 whitespace-pre-wrap text-sm text-red-300">{this.state.err.message}</pre>
        </div>
      );
    return this.props.children;
  }
}

export default function SignIn() {
  return (
    <Boundary>
      <SignInPage />
    </Boundary>
  );
}