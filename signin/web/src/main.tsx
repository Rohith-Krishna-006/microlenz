import React from "react";
import ReactDOM from "react-dom/client";
import {
  BrowserRouter,
  Route,
  Routes,
  Navigate
} from "react-router-dom";

import {
  QueryClient,
  QueryClientProvider
} from "@tanstack/react-query";

import SignIn from "@/pages/SignIn";
import "./index.css";

const qc = new QueryClient();

function PersonaRouter() {
  const [role, setRole] = React.useState("");
  const [loading, setLoading] = React.useState(true);

  React.useEffect(() => {
    async function verify() {
      try {
        const session = JSON.parse(
          sessionStorage.getItem("microlenz_session") || "null"
        );

        if (!session?.access_token) {
          window.location.replace("/signin");
          return;
        }

        const response = await fetch(
          `${import.meta.env.VITE_API_BASE_URL ?? ""}/v1/auth/me`,
          {
            headers: {
              Authorization: `Bearer ${session.access_token}`
            }
          }
        );

        if (!response.ok) throw new Error("Invalid session");

        const user = await response.json();

        sessionStorage.setItem(
          "microlenz_session",
          JSON.stringify({
            access_token: session.access_token,
            user
          })
        );

        const assignedRole = user.roles?.[0] || "";
        setRole(assignedRole);

        if (assignedRole === "Analyst") {
          window.location.replace("/analyst/index.html");
          return;
        }

        setLoading(false);
      } catch {
        sessionStorage.removeItem("microlenz_session");
        window.location.replace("/signin");
      }
    }

    verify();
  }, []);

  if (loading) return <p>Verifying session...</p>;

  return (
    <main style={{ padding: 40 }}>
      <h1>MicrolenZ — {role}</h1>
      <p>Your persona dashboard is not yet available.</p>

      <button onClick={() => {
        sessionStorage.removeItem("microlenz_session");
        window.location.replace("/signin");
      }}>
        Sign out
      </button>
    </main>
  );
}

ReactDOM.createRoot(
  document.getElementById("root")!
).render(
  <QueryClientProvider client={qc}>
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Navigate to="/signin" replace />} />
        <Route path="/signin" element={<SignIn />} />
        <Route path="/app" element={<PersonaRouter />} />
      </Routes>
    </BrowserRouter>
  </QueryClientProvider>
);