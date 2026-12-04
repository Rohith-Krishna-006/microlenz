import { RouterProvider } from "react-router/dom";
import { router } from "@/app/router";
import { WorkspaceQueryProvider } from "@/providers/WorkspaceQueryProvider";

export function App() {
  return (
    <WorkspaceQueryProvider>
      <RouterProvider router={router} />
    </WorkspaceQueryProvider>
  );
}
