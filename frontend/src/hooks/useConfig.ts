import { useQuery } from "@tanstack/react-query";

import { api, type AppConfig } from "../api/client";

export function useConfig() {
  return useQuery({
    queryKey: ["config"],
    queryFn: () => api<AppConfig>("/api/config"),
    staleTime: 5 * 60_000,
  });
}
