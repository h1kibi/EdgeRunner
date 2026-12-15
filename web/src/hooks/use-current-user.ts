"use client";

import { useState, useSyncExternalStore } from "react";

import { APP_CONFIG } from "@/config/app-config";
import { auth, type CurrentUser } from "@/lib/auth";
import { MOCK } from "@/lib/mock/enabled";
import { defaultProfile, readProfile, subscribeProfile } from "@/lib/preview-profiles";

const FALLBACK: CurrentUser = {
  id: "1",
  name: APP_CONFIG.name,
  username: "artex",
  email: "",
  avatar: "",
  role: "operator",
};

export function useCurrentUser(): CurrentUser {
  const [user] = useState(() => (MOCK ? defaultProfile : (auth.getCurrentUser() ?? FALLBACK)));
  const selected = useSyncExternalStore(subscribeProfile, readProfile, () => undefined) ?? defaultProfile;
  return { ...user, name: selected.name, avatar: selected.avatar };
}
