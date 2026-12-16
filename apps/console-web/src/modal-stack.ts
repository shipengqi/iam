/** Depth handles nested effects (React mounts children before parents). */
export function createModalStack() {
  const entries: { id: symbol; depth: number; close: () => void }[] = [];
  return {
    add(depth: number, close: () => void) {
      const entry = { id: Symbol(), depth, close };
      entries.push(entry);
      return () => { const index = entries.indexOf(entry); if (index >= 0) entries.splice(index, 1); };
    },
    escape(event: { key: string; defaultPrevented: boolean; preventDefault(): void }) {
      if (event.key !== "Escape" || event.defaultPrevented) return;
      const top = entries.reduce<typeof entries[number] | undefined>((top, entry) => !top || entry.depth >= top.depth ? entry : top, undefined);
      if (!top) return;
      event.preventDefault();
      top.close();
    },
  };
}
