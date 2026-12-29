import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// https://vite.dev/config/
export default defineConfig({
  base: './',   // so the dashboard also works under a path, such as /network/
  plugins: [react()],
  server: { proxy: { '/api': 'http://127.0.0.1:8000' } },
})
