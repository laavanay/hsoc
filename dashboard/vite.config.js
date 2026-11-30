import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'

// https://vite.dev/config/
export default defineConfig({
  plugins: [react()],
  server: {
    host: true,
    port: 5173,
    proxy: {
      '/api': 'http://localhost:8000',
      '/soar': 'http://localhost:8000',
      '/incidents': 'http://localhost:8000',
      '/feedback': 'http://localhost:8000',
      '/knowledge': 'http://localhost:8000',
      '/models': 'http://localhost:8000',
      '/stream': {
        target: 'http://localhost:8000',
        ws: true,
      },
      '/health': 'http://localhost:8000',
    },
  },
})
