import { writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { defineConfig, type Plugin } from 'vite';
import { svelte } from '@sveltejs/vite-plugin-svelte';

function preserveDistGitkeep(): Plugin {
  return {
    name: 'wallphp-preserve-dist-gitkeep',
    closeBundle() {
      writeFileSync(resolve(import.meta.dirname, 'dist', '.gitkeep'), '', 'utf8');
    }
  };
}

export default defineConfig({
  plugins: [svelte(), preserveDistGitkeep()],
  build: {
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false
  },
  server: {
    port: 5173,
    strictPort: false
  }
});
