"use client";

import { useEffect, useState } from "react";

import { useRouter } from "next/navigation";

import { api } from "@/lib/api";
import { auth } from "@/lib/auth";

import { SetupPanel, type SetupStatus } from "./setup-panel";

export default function SetupPage() {
  const router = useRouter();
  const [status, setStatus] = useState<SetupStatus>("checking");

  useEffect(() => {
    // Only a confirmed uninitialized account may display the password form.
    api
      .authStatus()
      .then(({ initialized }) => {
        if (initialized) router.replace("/login/");
        else if (initialized === false) setStatus("ready");
        else setStatus("unavailable");
      })
      .catch(() => setStatus("unavailable"));
  }, [router]);

  async function savePassword(password: string) {
    const { token } = await api.initPassword(password);
    auth.setToken(token);
    router.replace("/dashboard/");
  }

  return <SetupPanel status={status} onSave={savePassword} />;
}
