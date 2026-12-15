import type { CurrentUser } from "@/lib/auth";
import { deleteClientCookie, getClientCookie, setClientCookie } from "@/lib/cookie.client";
import { THEME_PRESET_VALUES, type ThemePreset } from "@/lib/preferences/theme";

export const profileStorageKey = "edgerunner.preview.profile";
const profileChanged = "edgerunner:profile-changed";

function profile(name: string, preset: ThemePreset) {
  const user: CurrentUser = { id: name, username: name, name, avatar: `/ui-media/icon/user/${name}.png`, email: "", role: "operator" };
  return { ...user, preset, themeKey: `edgerunner.theme.${name}` };
}

export const defaultProfile = profile("Lucy", "nc-moon");
export const previewProfiles = [profile("David", "nc-edge"), defaultProfile, profile("Rebecca", "nc-rebecca")];

export function readProfile() {
  const id = sessionStorage.getItem(profileStorageKey);
  return previewProfiles.find((user) => user.id === id);
}

export function readProfilePreset() {
  const { themeKey, preset } = readProfile() ?? defaultProfile;
  const saved = getClientCookie(themeKey);
  return THEME_PRESET_VALUES.find((value) => value === saved) ?? preset;
}

export function saveProfilePreset(value: ThemePreset) {
  const { themeKey, preset } = readProfile() ?? defaultProfile;
  if (value === preset) deleteClientCookie(themeKey);
  else setClientCookie(themeKey, value, 365);
}

export function selectProfile(user: CurrentUser) {
  sessionStorage.setItem(profileStorageKey, user.id);
  window.dispatchEvent(new Event(profileChanged));
}

export function clearProfile() {
  sessionStorage.removeItem(profileStorageKey);
}

export function subscribeProfile(listener: () => void) {
  window.addEventListener(profileChanged, listener);
  return () => window.removeEventListener(profileChanged, listener);
}
