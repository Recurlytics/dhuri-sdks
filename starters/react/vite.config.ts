import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

// The redirect address registered in Dhuri One names this port.
export default defineConfig({ plugins: [react()], server: { port: 5173, strictPort: true } });
