<template>
  <section>
    <h2>Admin</h2>
    <p>
      This route is guarded by
      <code>routeGuard({ groups: ['admin'], onAccessDenied: '/' })</code>.
      Signed-in users outside the <code>admin</code> group are sent back home.
    </p>
  </section>
</template>
