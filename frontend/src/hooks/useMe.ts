import { useQuery } from "@tanstack/react-query";

import { ApiError, api, type Me } from "../api/client";

export function useMe() {
  return useQuery({
    queryKey: ["me"],
    queryFn: async () => {
      try {
        return await api<Me>("/api/auth/me");
      } catch (err) {
        if (err instanceof ApiError && err.status === 401) return null;
        throw err;
      }
    },
    staleTime: 60_000,
    // 403 mfa_setup_required is surfaced as an error so RequireAuth can redirect.
    retry: (count, err) => !(err instanceof ApiError) && count < 1,
  });
}
