import { defineConfig } from 'vitest/config'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { fileURLToPath, URL } from 'node:url'
export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: { alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) } },
  server: {
    host: '127.0.0.1',
    port: 1420,
    strictPort: true,
    watch: {
      ignored: [
        '**/.tools/**',
        '**/tests/integration/**',
        '**/*.exe',
        '**/sensor/**',
        '**/crates/**',
        '**/target/**',
        '**/scripts/**',
        '**/docs/**',
        '**/src-tauri/**',
        '**/.data/**',
        '**/ml/**',
        '**/datasets/**',
      ],
    },
    fs: {
      deny: [
        '.env',
        '.env.*',
        '**/*.{crt,pem,key}',
        '**/.git/**',
        '**/.tools/**',
        '**/tests/integration/**',
        '**/*.exe',
        '**/sensor/**',
        '**/crates/**',
        '**/target/**',
        '**/scripts/**',
        '**/docs/**',
        '**/datasets/**',
        '**/.data/**',
        '**/ml/**',
        '**/src-tauri/**',
      ],
    },
  },
  test: { include: ['src/**/*.test.ts'] },
})
