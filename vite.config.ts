import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import fs from 'fs';
import path from 'path';
import {defineConfig, type UserConfig} from 'vite';

export default defineConfig((): UserConfig => {
  const isHmrDisabled =
    process.env.DISABLE_HMR === 'true' ||
    Boolean(process.env.K_SERVICE) ||
    (typeof process.env.APP_URL === 'string' && process.env.APP_URL.includes('.run.app'));

  return {
    plugins: [
      react(),
      tailwindcss(),
      {
        name: 'disable-hmr-ws-in-hosted-preview',
        apply: 'serve' as const,
        transform(code: string, id: string) {
          if (!isHmrDisabled) {
            return null;
          }
          const normalizedId = id.replace(/\\/g, '/');
          if (
            normalizedId.includes('vite/dist/client/client.mjs') ||
            normalizedId.endsWith('/@vite/client')
          ) {
            return code.replace(
              /transport\.connect\(createHMRHandler\(handleMessage\)\);?/,
              '/* HMR WebSocket disabled in hosted preview */',
            );
          }
          return null;
        },
      },
      // Copies src/assets into dist/ so root-relative URLs like
      // "/src/assets/images/..." (e.g. generate_image output) still resolve
      // in production builds. Do not remove.
      {
        name: 'copy-unbundled-src-assets',
        apply: 'build' as const,
        closeBundle(error?: Error): void {
          if (error) {
            return;
          }
          const distDir = path.resolve(__dirname, 'dist');
          const srcAssets = path.resolve(__dirname, 'src/assets');
          const distAssets = path.resolve(distDir, 'src/assets');
          if (fs.existsSync(distDir) && fs.existsSync(srcAssets)) {
            fs.cpSync(srcAssets, distAssets, {recursive: true, force: true});
          }
        },
      },
    ],
    resolve: {
      alias: {
        '@': path.resolve(__dirname, '.'),
      },
    },
    server: {
      allowedHosts: true as const,
      // HMR is disabled in AI Studio hosted preview (or via DISABLE_HMR=true).
      // File watching is disabled to prevent flickering during agent edits and blocked WS errors behind the proxy.
      hmr: !isHmrDisabled,
      ws: isHmrDisabled ? (false as const) : undefined,
      watch: isHmrDisabled ? null : {},
    },
  };
});
