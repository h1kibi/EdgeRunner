"use client";

import { type FormEvent, useEffect, useState } from "react";

import Image from "next/image";
import { useRouter } from "next/navigation";

import { Check, ChevronsRight } from "lucide-react";

import { startHackTransition } from "@/components/hack-transition";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { APP_CONFIG } from "@/config/app-config";
import { api } from "@/lib/api";
import { auth } from "@/lib/auth";
import { MOCK } from "@/lib/mock/enabled";
import { defaultProfile, previewProfiles, selectProfile } from "@/lib/preview-profiles";

export default function LoginPage() {
  const router = useRouter();
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const [checking, setChecking] = useState(!MOCK);
  const [profile, setProfile] = useState(defaultProfile);
  const [entering, setEntering] = useState(false);

  useEffect(() => {
    if (MOCK) return;
    const token = auth.getToken();
    if (token) {
      auth.setToken(token);
      window.location.replace("/dashboard/");
      return;
    }
    api
      .authStatus()
      .then(({ initialized }) => {
        if (!initialized) router.replace("/setup");
      })
      .catch(() => setError("无法连接到后端服务"))
      .finally(() => setChecking(false));
  }, [router]);

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    if (loading || entering) return;
    if (!MOCK) {
      setLoading(true);
      setError("");
      try {
        const { token } = await api.login(APP_CONFIG.name, password);
        auth.setToken(token);
      } catch {
        setError("用户名或密码错误");
        return;
      } finally {
        setLoading(false);
      }
    }
    selectProfile(profile);
    setEntering(true);
    startHackTransition({ name: profile.name, avatar: profile.avatar });
  }

  if (checking) {
    return (
      <p className="entry-checking" role="status">
        正在验证身份
      </p>
    );
  }

  return (
    <form onSubmit={handleSubmit} className="entry-form" inert={entering}>
      <fieldset className="entry-profiles" aria-label="选择角色" disabled={loading}>
        {previewProfiles.map((user) => (
          <button
            key={user.id}
            type="button"
            data-profile={user.name}
            aria-pressed={profile.id === user.id}
            onClick={() => setProfile(user)}
          >
            <span className="entry-portrait">
              <Image src={user.avatar} alt="" width={1080} height={1448} loading="eager" draggable={false} />
            </span>
            <span className="entry-name">{user.name}</span>
            {profile.id === user.id && (
              <span className="entry-check">
                <Check strokeWidth={3.5} aria-hidden />
              </span>
            )}
          </button>
        ))}
      </fieldset>
      {!MOCK && (
        <div className="entry-password">
          <Label htmlFor="password">访问密码</Label>
          <Input
            id="password"
            type="password"
            value={password}
            onChange={(event) => setPassword(event.target.value)}
            autoComplete="current-password"
            required
          />
        </div>
      )}
      {error && <p role="alert">{error}</p>}
      <button className="entry-login" type="submit" disabled={loading || entering || (!MOCK && !password)}>
        <span>{loading ? "Hiring…" : "Hiring"}</span>
        <ChevronsRight aria-hidden />
      </button>
    </form>
  );
}
