// The page's module list: Gatecrasher embeds Surface's core with the approvals module and its
// own runslots module (cmd/gatecrasher/surface.go). Keep it in step with surfaceModules there.
import type { ModuleWeb } from "@hollis-labs/surface-page/sdk"
import runslots from "@/modules/runslots"
import approvals from "@surface/modules/approvals"

export const app = { name: "gatecrasher", title: "Gatecrasher" }

export const modules: Record<string, ModuleWeb> = {
  approvals,
  runslots,
}
