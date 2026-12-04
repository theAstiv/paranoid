<script>
  import { onMount } from 'svelte'
  import { get } from 'svelte/store'
  import Router, { push, location } from 'svelte-spa-router'
  import { link } from 'svelte-spa-router'
  import Dashboard from './routes/Dashboard.svelte'
  import Home from './routes/Home.svelte'
  import NewModel from './routes/NewModel.svelte'
  import Results from './routes/Results.svelte'
  import Review from './routes/Review.svelte'
  import AttackTree from './routes/AttackTree.svelte'
  import TestCases from './routes/TestCases.svelte'
  import Library from './routes/Library.svelte'
  import Settings from './routes/Settings.svelte'
  import ReviewContext from './routes/ReviewContext.svelte'
  import CodeSources from './routes/CodeSources.svelte'
  import Login from './routes/Login.svelte'
  import Register from './routes/Register.svelte'
  import Members from './routes/Members.svelte'
  import ProjectSettings from './routes/ProjectSettings.svelte'
  import AdminUsers from './routes/AdminUsers.svelte'
  import ModelDiff from './routes/ModelDiff.svelte'
  import NotFound from './routes/NotFound.svelte'
  import {
    config, notification, notify, currentUser,
    currentProject, projects, notifications, notifUnread, menuOpen, reconcileProject,
  } from './lib/stores.js'
  import { getConfig, fetchMe, logout, listProjects, createProject, listNotifications, markAllNotificationsRead, markNotificationRead } from './lib/api.js'
  import { canEditProject, initials, relativeTime } from './lib/utils.js'
  import { focusLeft } from './lib/focus.js'
  import { isKnownRoute, notificationPath, pageTitle, screenLabel as screenLabelFor } from './lib/navigation.js'

  const routes = {
    '/': Home,
    '/dashboard': Dashboard,
    '/login': Login,
    '/register': Register,
    '/models/new': NewModel,
    '/models/:id': Results,
    '/models/:id/review': Review,
    '/models/:id/diff': ModelDiff,
    '/models/:id/context': ReviewContext,
    '/library': Library,
    '/settings': Settings,
    '/threats/:id/attack-tree': AttackTree,
    '/threats/:id/test-cases': TestCases,
    '/sources': CodeSources,
    '/members': Members,
    '/projects/settings': ProjectSettings,
    '/admin/users': AdminUsers,
    // Last: any other hash (a typo, a stale link) gets a page, not a blank (BB-113).
    '*': NotFound,
  }

  // Routes that render standalone (no sidebar/topbar chrome)
  const STANDALONE_ROUTES = new Set(['/login', '/register'])
  $: isStandalone = STANDALONE_ROUTES.has($location)

  // Active-route helper for nav items. A reactive declaration, not a plain
  // function: legacy-mode templates only re-run a call when its arguments or
  // the function itself change, so a function reading $location left the
  // highlight (and aria-current) on the page the shell first loaded.
  /** @type {(path: string) => boolean} */
  $: isActive = (path) => path === '/' ? $location === '/' : $location.startsWith(path)

  // Backend health
  let backendOk = true

  async function checkHealth() {
    try {
      const r = await fetch('/health')
      backendOk = r.ok
    } catch { backendOk = false }
  }

  async function handleLogout() {
    menuOpen.set(null)
    try { await logout() } catch { /* ignore */ }
    push('/login')
  }

  function toggleMenu(name) {
    menuOpen.update(m => m === name ? null : name)
  }

  function closeMenu() {
    menuOpen.set(null)
  }

  // Escape closes the open overlay and gives focus back to its trigger (BB-100).
  function handleKeydown(event) {
    if (event.key !== 'Escape') return
    const open = get(menuOpen)
    if (!open) return
    menuOpen.set(null)
    document.querySelector(`[data-menu-trigger="${open}"]`)?.focus()
  }

  // Tabbing out of an open menu closes it, so it doesn't stay drawn over the
  // link that now has focus (BB-100). The listener sits on the element that
  // holds both the trigger and the menu.
  function closeOnFocusOut(name) {
    return (event) => {
      if (get(menuOpen) === name && focusLeft(event)) menuOpen.set(null)
    }
  }

  // The skip link can't use its hash: the router would read "#content" as a
  // route and show the not-found page (BB-108).
  function skipToContent() {
    document.getElementById('content')?.focus()
  }

  // The `autofocus` attribute is flagged because it is disorienting on page
  // load. Here the input only exists after the user opens the new-project
  // form, so focusing it on mount is the expected behavior.
  function focusOnMount(node) {
    node.focus()
  }

  async function handleMarkAllRead() {
    try {
      await markAllNotificationsRead()
      notifications.update(ns => ns.map(n => ({ ...n, is_read: true })))
    } catch { /* ignore */ }
  }

  // Opens what the notification is about (BB-65); marking it read never
  // holds the navigation up.
  async function handleNotificationClick(n) {
    const path = notificationPath(n)
    if (path) {
      menuOpen.set(null)
      push(path)
    }
    if (n.is_read) return
    try {
      await markNotificationRead(n.id)
      notifications.update(ns => ns.map(x => (x.id === n.id ? { ...x, is_read: true } : x)))
    } catch { /* ignore */ }
  }

  // Project name for display
  $: projectName = $currentProject?.name ?? 'No project'

  // Whether current user can manage (owner or admin)
  $: canManageProject = $currentProject?.member_role === 'owner' || $currentUser?.is_admin
  // Creating a model needs editor; a viewer would get a 403.
  $: canCreateModel = canEditProject($currentProject, $currentUser)

  // New project inline form state
  let showNewProjectForm = false
  let newProjectName = ''
  let creatingProject = false

  // Reset inline form when the project dropdown closes
  $: if ($menuOpen !== 'project') {
    showNewProjectForm = false
    newProjectName = ''
  }

  async function handleCreateProject() {
    if (!newProjectName.trim()) return
    creatingProject = true
    try {
      const proj = await createProject({ name: newProjectName.trim() })
      projects.update(ps => [proj, ...ps])
      currentProject.set(proj)
      newProjectName = ''
      showNewProjectForm = false
      closeMenu()
    } catch (err) {
      notify('error', `Failed to create project: ${err.message}`)
    } finally {
      creatingProject = false
    }
  }


  // The line under a project's name: archived, else the user's role in it.
  // (It said "personal" for every project: there is no org.)
  const projectLabel = p => (p?.is_archived ? 'archived' : p?.member_role ?? 'project')

  // With admin-only registration only an instance admin can create projects.
  $: canCreateProject = $config?.registration !== 'admin_only' || !!$currentUser?.is_admin

  // Breadcrumb screen name, and a tab title per page (BB-109)
  $: screenLabel = screenLabelFor($location)
  $: document.title = pageTitle($location, isKnownRoute($location, Object.keys(routes)))

  // Boot sequence
  onMount(async () => {
    await fetchMe()
    checkHealth()
    setInterval(checkHealth, 30000)
  })

  // Config, projects and notifications need a session, so they 401 before
  // login (and a 401 sends the page to #/login, even from Register). Load them
  // whenever a different user becomes current: page load (fetchMe, which also
  // resolves the anonymous admin with auth off), login, register.
  let workspaceUserId = null
  $: if ($currentUser?.id && $currentUser.id !== workspaceUserId) {
    workspaceUserId = $currentUser.id
    loadConfig()
    loadWorkspace()
  }

  async function loadConfig() {
    try {
      const cfg = await getConfig()
      config.set(cfg)
      if (cfg.first_run && get(location) !== '/settings') push('/settings')
    } catch (err) {
      console.warn('Config bootstrap failed — first-run redirect skipped.', err)
    }
  }

  async function loadWorkspace() {
    try {
      const [proj, notifs] = await Promise.all([listProjects(), listNotifications()])
      projects.set(proj)
      notifications.set(notifs)
      // Re-pick from the new list: a previous user's project object carries
      // their member_role, and may be one this user isn't in.
      currentProject.set(reconcileProject(get(currentProject), proj))
    } catch { /* non-fatal */ }
  }
</script>

<svelte:window on:keydown={handleKeydown} />

<!-- Full-bleed backdrop: closes any open overlay on a click outside it. It is
     a pointer target only, so it is hidden from assistive tech; the keyboard
     closes a menu with Escape or by tabbing out of it (BB-100). -->
{#if $menuOpen}
  <div class="fixed inset-0 z-40" aria-hidden="true" on:click={closeMenu}></div>
{/if}

{#if isStandalone}
  <!-- Standalone layout: Login / Register render without chrome -->
  <Router {routes} />
{:else}
  <!-- App shell: sidebar + topbar + content -->
  <div class="flex min-h-screen bg-c-bg text-c-text">

    <!-- Skip link: the first tab stop, hidden until focused (BB-108) -->
    <a href="#content" on:click|preventDefault={skipToContent}
      class="sr-only focus:not-sr-only btn-primary focus:fixed focus:top-3 focus:left-3 focus:z-[60]"
    >Skip to content</a>

    <!-- ── Sidebar ──────────────────────────────────────────────────────── -->
    <aside class="fixed inset-y-0 left-0 {$menuOpen === 'project' || $menuOpen === 'user' ? 'z-50' : 'z-30'} flex flex-col w-[264px] bg-c-sidebar border-r border-c-border-soft">

      <!-- Brand -->
      <div class="flex items-center gap-2.5 px-5 h-[54px] border-b border-c-divider flex-shrink-0">
        <!-- Shield icon with teal gradient -->
        <svg class="w-7 h-7 flex-shrink-0" viewBox="0 0 28 28" fill="none">
          <defs>
            <linearGradient id="shield-grad" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stop-color="#2BD4C0"/>
              <stop offset="100%" stop-color="#1B9C8E"/>
            </linearGradient>
          </defs>
          <path d="M14 3L4 7v7c0 6.1 4.3 11.7 10 13 5.7-1.3 10-6.9 10-13V7L14 3z"
            fill="url(#shield-grad)" stroke="none"/>
          <path d="M9.5 14l3 3 6-6" stroke="#0A0E16" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
        <div class="flex items-baseline gap-1.5">
          <span class="font-mono font-semibold text-c-text text-[15px]">paranoid</span>
          {#if $config?.version}
            <span class="font-mono text-[11px] text-c-faint tracking-wider">v{$config.version}</span>
          {/if}
        </div>
      </div>

      <!-- Project switcher -->
      <div class="px-3 pt-3 pb-2 flex-shrink-0" on:focusout={closeOnFocusOut('project')}>
        <button
          on:click={() => toggleMenu('project')}
          data-menu-trigger="project"
          aria-haspopup="menu"
          aria-expanded={$menuOpen === 'project'}
          class="w-full flex items-center gap-2.5 px-3 py-2 rounded-panel hover:bg-c-panel transition-colors"
          aria-label="Switch project"
        >
          <!-- Project tile -->
          <div class="w-7 h-7 rounded-[6px] bg-c-accent flex items-center justify-center flex-shrink-0">
            <span class="font-mono font-semibold text-[12px] text-[#04141A]">
              {projectName.charAt(0).toUpperCase()}
            </span>
          </div>
          <div class="flex-1 min-w-0 text-left">
            <p class="font-mono text-[10px] text-c-faint uppercase tracking-[0.08em] leading-none mb-0.5">
              {projectLabel($currentProject)}
            </p>
            <p class="text-[13px] font-semibold text-c-text truncate">{projectName}</p>
          </div>
          <svg class="w-3.5 h-3.5 text-c-faint flex-shrink-0" viewBox="0 0 20 20" fill="currentColor">
            <path fill-rule="evenodd" d="M10 3a1 1 0 01.707.293l3 3a1 1 0 01-1.414 1.414L10 5.414 7.707 7.707a1 1 0 01-1.414-1.414l3-3A1 1 0 0110 3zm-3.707 9.293a1 1 0 011.414 0L10 14.586l2.293-2.293a1 1 0 011.414 1.414l-3 3a1 1 0 01-1.414 0l-3-3a1 1 0 010-1.414z" clip-rule="evenodd"/>
          </svg>
        </button>

        <!-- Project switcher dropdown -->
        {#if $menuOpen === 'project'}
          <div class="absolute left-3 mt-1 w-[240px] bg-c-panel border border-c-border rounded-card shadow-xl z-50 animate-pop-in py-1.5">
            <p class="font-mono text-[10px] text-c-faint uppercase tracking-[0.08em] px-3 pb-1.5 pt-0.5">Switch project</p>
            <!-- Current project -->
            <button class="w-full flex items-center gap-2.5 px-3 py-2 bg-c-accent/10 text-left" aria-current="true">
              <div class="w-6 h-6 rounded-chip bg-c-accent flex items-center justify-center flex-shrink-0">
                <span class="font-mono text-[11px] font-semibold text-[#04141A]">{projectName.charAt(0)}</span>
              </div>
              <div class="flex-1 min-w-0">
                <p class="text-[13px] font-semibold text-c-accent truncate">{projectName}</p>
                <p class="text-[11px] text-c-faint">{projectLabel($currentProject)}</p>
              </div>
            </button>
            {#each $projects.filter(p => p.id !== $currentProject?.id) as p}
              <button
                class="w-full flex items-center gap-2.5 px-3 py-2 hover:bg-c-panel2 text-left transition-colors"
                on:click={() => { currentProject.set(p); closeMenu() }}
              >
                <div class="w-6 h-6 rounded-chip bg-c-border flex items-center justify-center flex-shrink-0">
                  <span class="font-mono text-[11px] font-semibold text-c-text2">{p.name.charAt(0)}</span>
                </div>
                <div class="flex-1 min-w-0">
                  <p class="text-[13px] font-semibold text-c-text2 truncate">{p.name}</p>
                  {#if p.is_archived}
                    <span class="font-mono text-[10px] px-1.5 py-px rounded-chip border chip-amber">archived</span>
                  {:else}
                    <p class="text-[11px] text-c-faint">{projectLabel(p)}</p>
                  {/if}
                </div>
              </button>
            {/each}
            <div class="border-t border-c-divider mt-1 pt-1">
              {#if showNewProjectForm}
                <div class="px-3 py-2 space-y-2">
                  <input
                    type="text"
                    bind:value={newProjectName}
                    placeholder="Project name"
                    class="field text-sm w-full"
                    use:focusOnMount
                    on:keydown={(e) => { if (e.key === 'Enter') handleCreateProject(); if (e.key === 'Escape') { showNewProjectForm = false; newProjectName = '' } }}
                  />
                  <div class="flex gap-2">
                    <button
                      type="button"
                      on:click={handleCreateProject}
                      disabled={creatingProject || !newProjectName.trim()}
                      class="flex-1 btn-primary text-xs py-1.5 disabled:opacity-50"
                    >
                      {creatingProject ? 'Creating…' : 'Create'}
                    </button>
                    <button
                      type="button"
                      on:click={() => { showNewProjectForm = false; newProjectName = '' }}
                      class="btn-ghost text-xs py-1.5 px-3"
                    >
                      Cancel
                    </button>
                  </div>
                </div>
              {:else if canCreateProject}
                <button
                  class="w-full flex items-center gap-2 px-3 py-2 text-[13px] text-c-muted hover:text-c-text hover:bg-c-panel2 text-left transition-colors"
                  on:click|stopPropagation={() => { showNewProjectForm = true }}
                >
                  <svg class="w-4 h-4" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8">
                    <path stroke-linecap="round" stroke-linejoin="round" d="M10 5v10M5 10h10"/>
                  </svg>
                  New project
                </button>
              {/if}
            </div>
          </div>
        {/if}
      </div>

      <!-- Nav groups -->
      <nav class="flex-1 overflow-y-auto px-3 pb-3 space-y-5">

        <!-- Project group -->
        <div>
          <p class="font-mono text-[10px] text-c-faint uppercase tracking-[0.08em] px-2 mb-1.5">Project</p>
          <ul class="space-y-0.5">
            <li>
              <a href="#/dashboard" use:link
                aria-current={isActive('/dashboard') ? 'page' : undefined}
                class="flex items-center gap-2.5 px-2.5 py-2 rounded-panel text-[13px] transition-colors
                  {isActive('/dashboard')
                    ? 'bg-c-accent/10 text-c-accent font-medium'
                    : 'text-c-text3 hover:bg-c-panel hover:text-c-text'}"
              >
                <!-- Dashboard icon -->
                <svg class="w-4 h-4 flex-shrink-0" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8">
                  <rect x="3" y="3" width="7" height="9" rx="1"/>
                  <rect x="12" y="3" width="5" height="5" rx="1"/>
                  <rect x="12" y="10" width="5" height="7" rx="1"/>
                  <rect x="3" y="14" width="7" height="3" rx="1"/>
                </svg>
                Dashboard
              </a>
            </li>
            <li>
              <a href="#/" use:link
                aria-current={isActive('/') && !isActive('/models') && !isActive('/sources') && !isActive('/settings') ? 'page' : undefined}
                class="flex items-center gap-2.5 px-2.5 py-2 rounded-panel text-[13px] transition-colors
                  {isActive('/') && !isActive('/models') && !isActive('/sources') && !isActive('/settings')
                    ? 'bg-c-accent/10 text-c-accent font-medium'
                    : 'text-c-text3 hover:bg-c-panel hover:text-c-text'}"
              >
                <!-- Grid icon -->
                <svg class="w-4 h-4 flex-shrink-0" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8">
                  <rect x="3" y="3" width="6" height="6" rx="1"/>
                  <rect x="11" y="3" width="6" height="6" rx="1"/>
                  <rect x="3" y="11" width="6" height="6" rx="1"/>
                  <rect x="11" y="11" width="6" height="6" rx="1"/>
                </svg>
                Threat Models
              </a>
            </li>
            <li>
              <a href="#/sources" use:link
                aria-current={isActive('/sources') ? 'page' : undefined}
                class="flex items-center gap-2.5 px-2.5 py-2 rounded-panel text-[13px] transition-colors
                  {isActive('/sources')
                    ? 'bg-c-accent/10 text-c-accent font-medium'
                    : 'text-c-text3 hover:bg-c-panel hover:text-c-text'}"
              >
                <!-- Nodes / code icon -->
                <svg class="w-4 h-4 flex-shrink-0" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8">
                  <circle cx="5" cy="10" r="2"/>
                  <circle cx="15" cy="5" r="2"/>
                  <circle cx="15" cy="15" r="2"/>
                  <path stroke-linecap="round" d="M7 10h4M7 10l3-3.5M7 10l3 3.5"/>
                </svg>
                Code Sources
              </a>
            </li>
            {#if canManageProject}
              <li>
                <a href="#/members" use:link
                  aria-current={isActive('/members') ? 'page' : undefined}
                  class="flex items-center gap-2.5 px-2.5 py-2 rounded-panel text-[13px] transition-colors
                    {isActive('/members')
                      ? 'bg-c-accent/10 text-c-accent font-medium'
                      : 'text-c-text3 hover:bg-c-panel hover:text-c-text'}"
                >
                  <!-- People icon (stroke-native paths) -->
                  <svg class="w-4 h-4 flex-shrink-0" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round">
                    <circle cx="8" cy="6" r="3"/>
                    <path d="M2 17c0-3.3 2.7-6 6-6s6 2.7 6 6"/>
                    <path d="M14 4a3 3 0 010 6M17 17a5 5 0 00-3-4.6"/>
                  </svg>
                  Members
                </a>
              </li>
              <li>
                <a href="#/projects/settings" use:link
                  aria-current={isActive('/projects/settings') ? 'page' : undefined}
                  class="flex items-center gap-2.5 px-2.5 py-2 rounded-panel text-[13px] transition-colors
                    {isActive('/projects/settings')
                      ? 'bg-c-accent/10 text-c-accent font-medium'
                      : 'text-c-text3 hover:bg-c-panel hover:text-c-text'}"
                >
                  <!-- Sliders icon -->
                  <svg class="w-4 h-4 flex-shrink-0" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8">
                    <path stroke-linecap="round" d="M4 5h12M4 10h12M4 15h12"/>
                    <circle cx="8" cy="5" r="2" fill="currentColor" stroke="none"/>
                    <circle cx="14" cy="10" r="2" fill="currentColor" stroke="none"/>
                    <circle cx="7" cy="15" r="2" fill="currentColor" stroke="none"/>
                  </svg>
                  Project Settings
                </a>
              </li>
            {/if}
            <!-- Instance settings: admin only; others get a read-only page by URL (BB-136) -->
            {#if $currentUser?.is_admin}
            <li>
              <a href="#/settings" use:link
                aria-current={isActive('/settings') ? 'page' : undefined}
                class="flex items-center gap-2.5 px-2.5 py-2 rounded-panel text-[13px] transition-colors
                  {isActive('/settings')
                    ? 'bg-c-accent/10 text-c-accent font-medium'
                    : 'text-c-text3 hover:bg-c-panel hover:text-c-text'}"
              >
                <!-- Sliders icon -->
                <svg class="w-4 h-4 flex-shrink-0" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8">
                  <path stroke-linecap="round" d="M4 5h12M4 10h12M4 15h12"/>
                  <circle cx="8" cy="5" r="2" fill="currentColor" stroke="none"/>
                  <circle cx="14" cy="10" r="2" fill="currentColor" stroke="none"/>
                  <circle cx="7" cy="15" r="2" fill="currentColor" stroke="none"/>
                </svg>
                Settings
              </a>
            </li>
            {/if}
          </ul>
        </div>

        <!-- Instance group (admin only) -->
        {#if $currentUser?.is_admin}
          <div>
            <p class="font-mono text-[10px] text-c-faint uppercase tracking-[0.08em] px-2 mb-1.5">Instance</p>
            <ul class="space-y-0.5">
              <li>
                <a href="#/admin/users" use:link
                  aria-current={isActive('/admin') ? 'page' : undefined}
                  class="flex items-center gap-2.5 px-2.5 py-2 rounded-panel text-[13px] transition-colors
                    {isActive('/admin')
                      ? 'bg-c-accent/10 text-c-accent font-medium'
                      : 'text-c-text3 hover:bg-c-panel hover:text-c-text'}"
                >
                  <!-- People icon -->
                  <svg class="w-4 h-4 flex-shrink-0" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8">
                    <path stroke-linecap="round" d="M13 6a3 3 0 11-6 0 3 3 0 016 0zM18 17c0-2.8-2.2-5-5-5H7c-2.8 0-5 2.2-5 5"/>
                  </svg>
                  Users
                  <span class="ml-auto font-mono text-[10px] chip-violet px-1.5 py-0.5 rounded-chip">ADMIN</span>
                </a>
              </li>
            </ul>
          </div>
        {/if}
      </nav>

      <!-- New Threat Model button -->
      {#if canCreateModel}
        <div class="px-3 pb-3 flex-shrink-0">
          <a href="#/models/new" use:link
            class="btn-primary w-full justify-center glow text-[13px]"
          >
            <svg class="w-4 h-4" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8">
              <path stroke-linecap="round" d="M10 4v12M4 10h12"/>
            </svg>
            New Threat Model
          </a>
        </div>
      {/if}

      <!-- User chip -->
      <div class="border-t border-c-divider px-3 py-2 flex-shrink-0 relative" on:focusout={closeOnFocusOut('user')}>
        <button
          on:click={() => toggleMenu('user')}
          data-menu-trigger="user"
          aria-haspopup="menu"
          aria-expanded={$menuOpen === 'user'}
          class="w-full flex items-center gap-2.5 px-2 py-2 rounded-panel hover:bg-c-panel transition-colors"
          aria-label="User menu"
        >
          <!-- Avatar with presence dot -->
          <div class="relative flex-shrink-0">
            <div class="w-7 h-7 rounded-full bg-c-accent/20 border border-c-accent/40 flex items-center justify-center">
              <span class="font-mono text-[11px] font-semibold text-c-accent">
                {initials($currentUser?.display_name || $currentUser?.username || '?')}
              </span>
            </div>
            <span class="absolute -bottom-0.5 -right-0.5 w-2.5 h-2.5 bg-c-green rounded-full border-2 border-c-sidebar animate-pulse-dot"></span>
          </div>
          <div class="flex-1 min-w-0 text-left">
            <p class="text-[13px] font-medium text-c-text truncate">
              {$currentUser?.display_name || $currentUser?.username || 'Guest'}
            </p>
            <p class="font-mono text-[11px] text-c-faint truncate">
              {$currentUser?.is_admin ? 'Instance admin' : 'Member'}
            </p>
          </div>
          <svg class="w-3.5 h-3.5 text-c-faint flex-shrink-0" viewBox="0 0 20 20" fill="currentColor">
            <path fill-rule="evenodd" d="M10 3a1 1 0 01.707.293l3 3a1 1 0 01-1.414 1.414L10 5.414 7.707 7.707a1 1 0 01-1.414-1.414l3-3A1 1 0 0110 3zm-3.707 9.293a1 1 0 011.414 0L10 14.586l2.293-2.293a1 1 0 011.414 1.414l-3 3a1 1 0 01-1.414 0l-3-3a1 1 0 010-1.414z" clip-rule="evenodd"/>
          </svg>
        </button>

        <!-- User menu overlay (pops up above the chip) -->
        {#if $menuOpen === 'user'}
          <div
            class="absolute bottom-full left-3 right-3 mb-2 bg-c-panel border border-c-border rounded-card shadow-xl z-50 animate-pop-in overflow-hidden"
          >
            <!-- Identity header -->
            <div class="px-4 py-3 border-b border-c-divider">
              <p class="text-[13px] font-semibold text-c-text truncate">
                {$currentUser?.display_name || $currentUser?.username || 'Guest'}
              </p>
              <p class="font-mono text-[11px] text-c-faint truncate mt-0.5">
                {$currentUser?.email || ''}
              </p>
            </div>
            {#if $currentUser?.is_admin}
            <div class="py-1">
              <a
                href="#/settings"
                use:link
                on:click={closeMenu}
                class="flex items-center gap-2.5 w-full px-4 py-2 text-[13px] text-c-text2 hover:bg-c-panel2 hover:text-c-text transition-colors"
              >
                <svg class="w-3.5 h-3.5 text-c-muted" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8">
                  <circle cx="10" cy="10" r="2"/>
                  <path stroke-linecap="round" d="M10 2v2M10 16v2M2 10h2M16 10h2M4.9 4.9l1.4 1.4M13.7 13.7l1.4 1.4M4.9 15.1l1.4-1.4M13.7 6.3l1.4-1.4"/>
                </svg>
                Instance settings
              </a>
            </div>
            {/if}
            <div class="py-1 {$currentUser?.is_admin ? 'border-t border-c-divider' : ''}">
              <button
                on:click={handleLogout}
                class="flex items-center gap-2.5 w-full px-4 py-2 text-[13px] text-c-critical hover:bg-c-critical/10 transition-colors text-left"
              >
                <svg class="w-3.5 h-3.5" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8">
                  <path stroke-linecap="round" d="M13 3h4v14h-4M8 7l-4 3 4 3M4 10h9"/>
                </svg>
                Sign out
              </button>
            </div>
          </div>
        {/if}
      </div>
    </aside>

    <!-- ── Main column (offset by sidebar) ──────────────────────────────── -->
    <div class="flex-1 min-w-0 flex flex-col ml-[264px] min-h-screen">

      <!-- Topbar -->
      <header class="sticky top-0 {$menuOpen === 'notif' ? 'z-50' : 'z-20'} flex items-center justify-between h-[54px] px-6 bg-c-bg/70 backdrop-blur-md border-b border-c-divider">
        <!-- Breadcrumb -->
        <div class="flex items-center gap-1.5 font-mono text-[12px] text-c-muted">
          <button
            on:click={() => push('/')}
            class="hover:text-c-text transition-colors truncate max-w-[120px]"
          >{projectName}</button>
          {#if screenLabel}
            <span class="text-c-faint">/</span>
            <span class="text-c-text2">{screenLabel}</span>
          {/if}
        </div>

        <!-- Right: backend status + notification bell -->
        <div class="flex items-center gap-4">
          <!-- Backend status -->
          <div class="hidden sm:flex items-center gap-1.5 font-mono text-[11px] {backendOk ? 'text-c-muted' : 'text-c-critical'}">
            <span class="w-1.5 h-1.5 rounded-full flex-shrink-0
              {backendOk ? 'bg-c-green animate-pulse-dot' : 'bg-c-critical'}">
            </span>
            {backendOk ? 'backend healthy' : 'backend unreachable'}
          </div>

          <!-- Notification bell -->
          <div class="relative" on:focusout={closeOnFocusOut('notif')}>
            <button
              on:click={() => toggleMenu('notif')}
              data-menu-trigger="notif"
              aria-haspopup="menu"
              aria-expanded={$menuOpen === 'notif'}
              aria-label="Notifications"
              class="relative w-[34px] h-[34px] flex items-center justify-center rounded-panel text-c-muted hover:text-c-text hover:bg-c-panel border border-c-border transition-colors"
            >
              <svg class="w-4 h-4" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8">
                <path stroke-linecap="round" d="M10 2a6 6 0 00-6 6v3.5L3 13h14l-1-1.5V8a6 6 0 00-6-6zM8 13v1a2 2 0 004 0v-1"/>
              </svg>
              {#if $notifUnread > 0}
                <span class="absolute -top-1 -right-1 w-4 h-4 rounded-full bg-c-critical text-[10px] font-mono font-semibold text-white flex items-center justify-center">
                  {$notifUnread > 9 ? '9+' : $notifUnread}
                </span>
              {/if}
            </button>

            <!-- Notifications panel -->
            {#if $menuOpen === 'notif'}
              <div
                class="absolute right-0 mt-2 w-80 bg-c-panel border border-c-border rounded-card shadow-xl z-50 animate-pop-in overflow-hidden"
              >
                <div class="flex items-center justify-between px-4 py-3 border-b border-c-divider">
                  <span class="text-[13px] font-semibold text-c-text">Notifications</span>
                  {#if $notifUnread > 0}
                    <button
                      on:click={handleMarkAllRead}
                      class="font-mono text-[11px] text-c-accent hover:underline"
                    >Mark all read</button>
                  {/if}
                </div>
                {#if $notifications.length === 0}
                  <div class="px-4 py-6 text-center text-[13px] text-c-muted">
                    No notifications
                  </div>
                {:else}
                  <ul class="max-h-80 overflow-y-auto">
                    {#each $notifications as n}
                      <li class="border-b border-c-divider last:border-0 {n.is_read ? '' : 'bg-c-accent/5'}">
                        <button
                          type="button"
                          on:click={() => handleNotificationClick(n)}
                          class="w-full flex items-start gap-3 px-4 py-3 text-left hover:bg-c-panel2 transition-colors">
                          <div class="w-7 h-7 rounded-chip bg-c-panel2 border border-c-border flex items-center justify-center flex-shrink-0 mt-0.5">
                            <svg class="w-3.5 h-3.5 text-c-muted" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.8">
                              <path stroke-linecap="round" d="M10 2a6 6 0 00-6 6v3.5L3 13h14l-1-1.5V8a6 6 0 00-6-6z"/>
                            </svg>
                          </div>
                          <div class="flex-1 min-w-0">
                            <p class="text-[13px] text-c-text2 leading-snug">{n.title}</p>
                            <p class="font-mono text-[11px] text-c-faint mt-0.5">{relativeTime(n.created_at)}</p>
                          </div>
                          {#if !n.is_read}
                            <span class="w-1.5 h-1.5 rounded-full bg-c-accent flex-shrink-0 mt-1.5"></span>
                          {/if}
                        </button>
                      </li>
                    {/each}
                  </ul>
                {/if}
              </div>
            {/if}
          </div>
        </div>
      </header>

      <!-- Notification banner. The live region stays in the DOM so screen readers
           announce each new toast (BB-102); an error toast is also an alert. -->
      <div role="status" aria-live="polite" data-testid="toast-region"
        class="fixed top-[54px] inset-x-0 z-20 flex justify-center pointer-events-none px-4 pt-3">
      {#if $notification}
          <div role={$notification.type === 'success' ? null : 'alert'}
            class="pointer-events-auto flex items-center gap-3 px-4 py-2.5 rounded-panel shadow-lg text-sm font-medium border
            {$notification.type === 'success'
              ? 'bg-c-green/10 text-c-green border-c-green/30'
              : 'bg-c-critical/10 text-c-critical border-c-critical/30'}">
            {#if $notification.type === 'success'}
              <svg class="w-4 h-4 flex-shrink-0" viewBox="0 0 20 20" fill="currentColor">
                <path fill-rule="evenodd" d="M16.707 5.293a1 1 0 010 1.414l-8 8a1 1 0 01-1.414 0l-4-4a1 1 0 011.414-1.414L8 12.586l7.293-7.293a1 1 0 011.414 0z" clip-rule="evenodd"/>
              </svg>
            {:else}
              <svg class="w-4 h-4 flex-shrink-0" viewBox="0 0 20 20" fill="currentColor">
                <path fill-rule="evenodd" d="M18 10a8 8 0 11-16 0 8 8 0 0116 0zm-7 4a1 1 0 11-2 0 1 1 0 012 0zm-1-9a1 1 0 00-1 1v4a1 1 0 102 0V6a1 1 0 00-1-1z" clip-rule="evenodd"/>
              </svg>
            {/if}
            {$notification.message}
            <button on:click={() => $notification = null} aria-label="Dismiss notification" class="ml-1 opacity-60 hover:opacity-100">
              <svg class="w-3.5 h-3.5" viewBox="0 0 20 20" fill="currentColor">
                <path fill-rule="evenodd" d="M4.293 4.293a1 1 0 011.414 0L10 8.586l4.293-4.293a1 1 0 111.414 1.414L11.414 10l4.293 4.293a1 1 0 01-1.414 1.414L10 11.414l-4.293 4.293a1 1 0 01-1.414-1.414L8.586 10 4.293 5.707a1 1 0 010-1.414z" clip-rule="evenodd"/>
              </svg>
            </button>
          </div>
      {/if}
      </div>

      <!-- Page content -->
      <!-- tabindex -1: the skip link moves focus here; it is not a tab stop -->
      <main id="content" tabindex="-1" class="flex-1 focus:outline-hidden">
        <Router {routes} />
      </main>
    </div>
  </div>
{/if}
