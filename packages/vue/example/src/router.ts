import { routeGuard } from '@monocloud/auth-vue';
import { createRouter, createWebHistory } from 'vue-router';
import Admin from './views/Admin.vue';
import Dashboard from './views/Dashboard.vue';
import Home from './views/Home.vue';

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', component: Home },
    { path: '/dashboard', component: Dashboard, beforeEnter: routeGuard() },
    {
      path: '/admin',
      component: Admin,
      beforeEnter: routeGuard({ groups: ['admin'], onAccessDenied: '/' }),
    },
  ],
});
