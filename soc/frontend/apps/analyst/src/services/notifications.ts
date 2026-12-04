import * as React from "react";
import { USE_MOCK_DATA } from "@microlenz/config";
import { api, endpoints, isApiConfigured } from "@microlenz/api-client";
import {
  INCOMING_DEMO_MESSAGES,
  SEED_INBOX_MESSAGES,
} from "@/data/mock/notifications";
import { commit } from "@/services/workspaceDb";
import { useAppStore } from "@/store/appStore";
import type { InboxMessage } from "@/types/domain";

/** Delays (ms after page load) at which demo messages arrive. */
const DEMO_ARRIVAL_DELAYS = [45000, 150000];

/**
 * Outlook / Microsoft Teams messages addressed to the analyst.
 * Demo mode seeds sample messages; live mode loads them from the API.
 */
export const notificationStore = {
  items: (USE_MOCK_DATA
    ? SEED_INBOX_MESSAGES.map((m) => ({ ...m }))
    : []) as InboxMessage[],
  pool: (USE_MOCK_DATA
    ? INCOMING_DEMO_MESSAGES.map((m) => ({ ...m }))
    : []) as Omit<InboxMessage, "t">[],
  subs: new Set<() => void>(),
  started: false,
  emit() {
    this.subs.forEach((listener) => listener());
  },
};

/** Adds a newly received message to the top of the list and announces it. */
export function receiveMessage(message: InboxMessage): void {
  notificationStore.items.unshift(message);
  notificationStore.emit();
  useAppStore
    .getState()
    .showToast(
      (message.src === "mail" ? "New email from " : "New Teams message from ") +
        message.from,
    );
}

/** Live mode: replaces the list with the messages returned by the backend. */
export async function loadInboxFromApi(): Promise<void> {
  if (USE_MOCK_DATA || !isApiConfigured()) return;
  try {
    const messages = await api.get<InboxMessage[]>(endpoints.notifications);
    notificationStore.items = messages;
    notificationStore.emit();
  } catch (error) {
    console.warn("[notifications] could not load messages", error);
  }
}

/** Subscribes the component to the message list and starts delivery once. */
export function useNotifications(): InboxMessage[] {
  const [, rerender] = React.useState(0);
  React.useEffect(() => {
    const listener = () => rerender((n) => n + 1);
    notificationStore.subs.add(listener);
    return () => {
      notificationStore.subs.delete(listener);
    };
  }, []);
  React.useEffect(() => {
    if (notificationStore.started) return;
    notificationStore.started = true;
    if (USE_MOCK_DATA) {
      DEMO_ARRIVAL_DELAYS.forEach((delay) =>
        setTimeout(() => {
          const next = notificationStore.pool.shift();
          if (next) receiveMessage({ ...next, t: Date.now() });
        }, delay),
      );
    } else {
      void loadInboxFromApi();
    }
  }, []);
  return notificationStore.items;
}

export function setNotificationRead(id: string, read: boolean): void {
  const message = notificationStore.items.find((m) => m.id === id);
  if (message) {
    message.read = read;
    notificationStore.emit();
  }
}

export function markAllNotificationsRead(): void {
  notificationStore.items.forEach((m) => {
    m.read = true;
  });
  notificationStore.emit();
  commit({
    category: "Notifications",
    action: "Marked all mail and Teams notifications as read",
    target: "Notifications",
  });
}
