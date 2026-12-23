import { DhuriProvider } from '@dhuri/one/react';
import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import './styles.css';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <DhuriProvider issuer={import.meta.env.VITE_DHURI_ISSUER} clientId={import.meta.env.VITE_DHURI_CLIENT_ID}>
      <App />
    </DhuriProvider>
  </StrictMode>,
);
