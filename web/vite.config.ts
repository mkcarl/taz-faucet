import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  build: {
    assetsInlineLimit: 0,
    outDir: 'dist',
    emptyOutDir: true,
    sourcemap: false,
    rollupOptions: {
      external: ['/wasm_exec.js'],
    },
  },
  worker: {
    format: 'es',
    rollupOptions: {
      external: ['/wasm_exec.js'],
    },
  },
});
