import { api } from "./api.ts";
import { t } from "./i18n/index.ts";
import { createAppBrandingEditor } from "./app-branding-editor.ts";
import type { AppBrandingOverlay, AppBrandingView } from "./data.ts";
import { useConsoleActions } from "./store.tsx";
import { useDraftCollection } from "./use-draft-collection.ts";

const editor = createAppBrandingEditor();
export function useAppBranding(id: string) {
  const { write } = useConsoleActions();
  const draft = useDraftCollection<AppBrandingOverlay, AppBrandingView>({
    collection: "apps",
    load: () => api.loadAppBranding(id),
    project: editor.normalize,
    patch: editor.update,
    validate: editor.validate,
    dirty: editor.dirty,
    write: async (overlay) => {
      const result = await write("APP_BRANDING_SAVE", { id, overlay: editor.overlayOf(overlay) });
      return result.ok ? { ...result, value: result.value as AppBrandingView } : result;
    },
    publish: async () => {
      const result = await write("APP_BRANDING_PUBLISH", { id });
      return result.ok ? { ...result, value: result.value as AppBrandingView } : result;
    },
    publishGuard: (overlay, baseline) => editor.dirty(overlay, baseline) ? t("branding.publishBlocked") : null,
  }, id);
  return { ...draft, view: draft.server };
}
