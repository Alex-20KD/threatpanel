import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// El build se escribe directamente en internal/web/dist para que
// `go:embed all:dist` lo incluya en el binario Go.
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    strictPort: true,
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8787',
        changeOrigin: false,
      },
    },
  },
  build: {
    outDir: '../internal/web/dist',
    emptyOutDir: true,
    assetsDir: 'assets',
    sourcemap: false,
    target: 'es2022',
  },
})
