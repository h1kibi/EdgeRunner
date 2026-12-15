"use client";

import { type FormEvent, useState } from "react";

import { ChevronsRight, Eye, EyeOff, Fingerprint, KeyRound, LoaderCircle, RefreshCw, ShieldCheck } from "lucide-react";

import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { APP_CONFIG } from "@/config/app-config";

import "./setup.css";

export type SetupStatus = "checking" | "ready" | "unavailable";
type SavePassword = (password: string) => Promise<void>;

type PasswordFieldProps = {
  id: "password" | "confirm";
  label: string;
  value: string;
  onChange: (value: string) => void;
};

function PasswordField({ id, label, value, onChange }: PasswordFieldProps) {
  const [visible, setVisible] = useState(false);
  const first = id === "password";
  const Icon = first ? KeyRound : ShieldCheck;
  const VisibilityIcon = visible ? EyeOff : Eye;

  return (
    <div className="setup-field">
      <Label htmlFor={id}>{label}</Label>
      <div className="setup-input">
        <Icon aria-hidden />
        <Input
          id={id}
          name={id}
          type={visible ? "text" : "password"}
          value={value}
          onChange={(event) => onChange(event.target.value)}
          autoComplete="new-password"
          placeholder={first ? "至少 8 位" : "再次输入密码"}
          required
        />
        <button
          type="button"
          aria-label={`${visible ? "隐藏" : "显示"}${label}`}
          aria-controls={id}
          onClick={() => setVisible(!visible)}
        >
          <VisibilityIcon aria-hidden />
        </button>
      </div>
    </div>
  );
}

function PasswordForm({ onSave }: { onSave: SavePassword }) {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (loading) return;
    if (password !== confirm) {
      setError("两次输入的密码不一致");
      return;
    }
    if (password.length < 8) {
      setError("密码长度至少 8 位");
      return;
    }
    setLoading(true);
    setError("");
    try {
      await onSave(password);
    } catch (err) {
      setError(err instanceof Error ? err.message.replace(/artex/gi, APP_CONFIG.name) : "初始化失败");
      setLoading(false);
    }
  }

  return (
    <form onSubmit={handleSubmit} onInput={() => setError("")} aria-busy={loading}>
      <fieldset disabled={loading}>
        <PasswordField id="password" label="新密码" value={password} onChange={setPassword} />
        <PasswordField id="confirm" label="确认密码" value={confirm} onChange={setConfirm} />
      </fieldset>
      {error && <p role="alert">{error}</p>}
      <button type="submit" className="setup-action" disabled={loading || !password || !confirm}>
        {loading ? "保存中…" : "设置密码并登录"}
        <ChevronsRight aria-hidden />
      </button>
    </form>
  );
}

export function SetupPanel({ status, onSave }: { status: SetupStatus; onSave: SavePassword }) {
  return (
    <section className="setup-panel" aria-labelledby="setup-heading">
      <header>
        <Fingerprint aria-hidden />
        <h2 id="setup-heading">{status === "unavailable" ? "无法确认初始化状态" : "初始化密码"}</h2>
      </header>
      {status === "checking" && (
        <p role="status">
          <LoaderCircle aria-hidden />
          正在确认账户状态
        </p>
      )}
      {status === "unavailable" && (
        <button type="button" className="setup-action" onClick={() => window.location.reload()}>
          重试
          <RefreshCw aria-hidden />
        </button>
      )}
      {status === "ready" && <PasswordForm onSave={onSave} />}
    </section>
  );
}
