// The page's module list: Gatecrasher embeds Surface's core with the approvals module only
// (cmd/gatecrasher/surface.go). Keep it in step with surfaceModules there.
import type { ModuleWeb } from "@hollis-labs/surface-page/sdk"
import approvals from "@surface/modules/approvals"

export const app = { name: "gatecrasher", title: "Gatecrasher" }

export const modules: Record<string, ModuleWeb> = {
  approvals,
}
