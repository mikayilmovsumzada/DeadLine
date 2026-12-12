import { bindings, defineConfig, exports } from "cf/config";
import * as entrypoint from "./src/index.ts" with { type: "cf-worker" };

export default defineConfig({
	worker: {
		name: "deadline",
		compatibilityDate: "2026-11-10",
		entrypoint,
		workersDev: true,
		previewUrls: false,
		assets: {
			runWorkerFirst: true, // təhlükəsizlik başlıqları bütün cavablara əlavə olunsun
			notFoundHandling: "404-page",
		},
		env: {
			ASSETS: bindings.assets(),
		},
		exports: {
			default: exports.worker({}),
			Relay: exports.durableObject({ storage: "sqlite" }),
		},
	},
});
