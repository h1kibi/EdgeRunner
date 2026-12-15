"use client";

import { type ReactElement, useState } from "react";

import { Check, KeyRound, LogOut } from "lucide-react";

import { Avatar, AvatarFallback, AvatarImage } from "@/components/ui/avatar";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { auth, type CurrentUser } from "@/lib/auth";
import { MOCK } from "@/lib/mock/enabled";
import { clearProfile, previewProfiles, selectProfile } from "@/lib/preview-profiles";
import { getInitials } from "@/lib/utils";

import { ChangePasswordDialog } from "./change-password-dialog";

export function ProfileAvatar({ user }: { user: CurrentUser }) {
  return (
    <Avatar data-account-avatar>
      <AvatarImage src={user.avatar || undefined} alt={user.name} />
      <AvatarFallback>{getInitials(user.name)}</AvatarFallback>
    </Avatar>
  );
}

type AccountSwitcherProps = {
  user: CurrentUser;
  children?: ReactElement;
  side?: "bottom" | "right" | "top";
};

export function AccountSwitcher({ user, children, side = "bottom" }: AccountSwitcherProps) {
  const [pwOpen, setPwOpen] = useState(false);

  function handleLogout() {
    clearProfile();
    if (!MOCK) auth.clearToken();
    window.location.replace("/login/");
  }

  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          {children ?? (
            <button type="button" aria-label={`切换角色，当前为 ${user.name}`} className="flex cursor-pointer">
              <ProfileAvatar user={user} />
            </button>
          )}
        </DropdownMenuTrigger>
        <DropdownMenuContent side={side} align="end" sideOffset={8} className="min-w-48" data-account-menu>
          {previewProfiles.map((profile) => (
            <DropdownMenuItem
              key={profile.id}
              data-switch-profile={profile.name}
              aria-current={profile.name === user.name}
              onSelect={() => selectProfile(profile)}
            >
              <ProfileAvatar user={profile} />
              {profile.name}
              {profile.name === user.name && <Check className="ml-auto text-primary" aria-hidden />}
            </DropdownMenuItem>
          ))}
          {!MOCK && (
            <DropdownMenuItem onSelect={() => setPwOpen(true)}>
              <KeyRound />
              修改密码
            </DropdownMenuItem>
          )}
          <DropdownMenuSeparator />
          <DropdownMenuItem onSelect={handleLogout} className="text-destructive focus:text-destructive">
            <LogOut />
            退出登录
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      {!MOCK && <ChangePasswordDialog open={pwOpen} onOpenChange={setPwOpen} />}
    </>
  );
}
