import * as React from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { QUERY_KEYS } from "@/services/workspaceApi";
import { snapshotWorkspace, subscribeWorkspace } from "@/services/workspaceDb";
export function WorkspaceQueryProvider({ children }) {
  const [A] = React.useState(() => new QueryClient());
  React.useEffect(
    () =>
      subscribeWorkspace(() =>
        A.setQueryData(QUERY_KEYS.workspace, snapshotWorkspace()),
      ),
    [A],
  );
  return <QueryClientProvider client={A}>{children}</QueryClientProvider>;
}
