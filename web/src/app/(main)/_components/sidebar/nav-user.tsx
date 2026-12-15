"use client";

import { ChevronsUpDown } from "lucide-react";

import { SidebarMenu, SidebarMenuButton, SidebarMenuItem, useSidebar } from "@/components/ui/sidebar";
import type { CurrentUser } from "@/lib/auth";

import { AccountSwitcher, ProfileAvatar } from "./account-switcher";

export function NavUser({ user }: { user: CurrentUser }) {
  const { isMobile } = useSidebar();

  return (
    <SidebarMenu>
      <SidebarMenuItem>
        <AccountSwitcher user={user} side={isMobile ? "top" : "right"}>
          <SidebarMenuButton size="lg" aria-label={`切换角色，当前为 ${user.name}`}>
            <ProfileAvatar user={user} />
            <span className="truncate font-semibold">{user.name}</span>
            <ChevronsUpDown className="ml-auto size-4" />
          </SidebarMenuButton>
        </AccountSwitcher>
      </SidebarMenuItem>
    </SidebarMenu>
  );
}
