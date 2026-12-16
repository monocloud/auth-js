import { createMonoCloud } from '@monocloud/auth-vue';
import { createApp } from 'vue';
import App from './App.vue';
import { router } from './router';
import './index.css';

/*
 * Before running this example, configure a Single Page Application client in
 * your MonoCloud dashboard with the following settings (using the dev origin
 * http://localhost:5173):
 *
 *   - Allowed Callback URLs:   http://localhost:5173
 *   - Allowed Sign-out URLs:   http://localhost:5173
 *   - Allowed Origins (CORS):  http://localhost:5173
 *   - Allow Access Tokens via the Browser:  ON
 *   - Allow Offline Access:                 ON  (required for offline_access)
 */
createApp(App)
  .use(router)
  .use(
    createMonoCloud({
      tenantDomain: 'https://<your-tenant-domain>',
      clientId: '<your-client-id>',
      defaultAuthParams: { scopes: 'openid profile email offline_access' },
    })
  )
  .mount('#app');
