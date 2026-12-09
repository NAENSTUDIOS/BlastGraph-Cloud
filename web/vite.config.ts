import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

function collectDistFiles(dir: string, root: string): string[] {
  const out: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...collectDistFiles(full, root));
    } else {
      const rel = path.relative(root, full).split(path.sep).join("/");
      if (rel === "sw.js" || rel === "precache-manifest.json" || rel.endsWith(".map")) {
        continue;
      }
      out.push(`./${rel}`);
    }
  }
  return out;
}

function generatePrecachePlugin(prefix: string): Plugin {
  return {
    name: "blastgraph-precache-manifest",
    apply: "build",
    closeBundle() {
      const outDir = path.resolve(__dirname, "dist");
      const swPath = path.join(outDir, "sw.js");
      if (!fs.existsSync(swPath)) return;

      const discovered = collectDistFiles(outDir, outDir).sort();
      const assets = ["./", ...discovered.filter((a) => a !== "./index.html")];
      if (discovered.includes("./index.html")) {
        assets.splice(1, 0, "./index.html");
      }

      const hasher = crypto.createHash("sha256");
      for (const a of assets) {
        if (a === "./") continue;
        const p = path.join(outDir, a.slice(2));
        hasher.update(a);
        hasher.update(String(fs.statSync(p).size));
      }
      const version = `1.0.0-${hasher.digest("hex").slice(0, 12)}`;
      const cacheName = `${prefix}-v${version}`;

      fs.writeFileSync(
        path.join(outDir, "precache-manifest.json"),
        JSON.stringify({ cacheName, version, assetCount: assets.length, assets }, null, 2),
      );

      let sw = fs.readFileSync(swPath, "utf8");
      sw = sw.replaceAll("__BLASTGRAPH_CACHE_VERSION__", version);
      sw = sw.replace(
        /\/\* __BLASTGRAPH_PRECACHE_START__ \*\/[\s\S]*?\/\* __BLASTGRAPH_PRECACHE_END__ \*\//,
        JSON.stringify(assets, null, 2),
      );
      fs.writeFileSync(swPath, sw);
    },
  };
}

export default defineConfig({
  base: process.env.VITE_BASE_PATH || "./",
  plugins: [react(), tailwindcss(), generatePrecachePlugin("blastgraph-cloud")],
  worker: {
    format: "es",
  },
  server: {
    host: "127.0.0.1",
    port: 5174,
    proxy: {
      "/api": {
        target: "http://127.0.0.1:8765",
        changeOrigin: false,
      },
    },
  },
  build: {
    outDir: "dist",
    sourcemap: false,
    chunkSizeWarningLimit: 1500,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes("node_modules/elkjs")) return "elk-vendor";
          if (id.includes("node_modules/@xyflow")) return "xyflow-vendor";
          if (id.includes("node_modules/lucide-react")) return "icons-vendor";
          return undefined;
        },
      },
    },
  },
});
